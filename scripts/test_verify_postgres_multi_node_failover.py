#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-tests for the PostgreSQL multi-node failover evidence runner."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_postgres_multi_node_failover",
    ROOT / "scripts" / "verify-postgres-multi-node-failover.py",
)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


@contextmanager
def dsn(value: str):
    previous = os.environ.get(MODULE.DSN_ENV)
    if value:
        os.environ[MODULE.DSN_ENV] = value
    else:
        os.environ.pop(MODULE.DSN_ENV, None)
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(MODULE.DSN_ENV, None)
        else:
            os.environ[MODULE.DSN_ENV] = previous


def fake_go(
    root: Path,
    *,
    version: str = "go1.25.12",
    fail: str = "",
    omit: str = "",
    skip: str = "",
    sensitive: str = "",
    exit_code: int = 0,
) -> list[str]:
    root.mkdir(parents=True, exist_ok=True)
    script = root / "fake-go.py"
    payload = {
        "version": version,
        "tests": list(MODULE.TESTS),
        "package": MODULE.PACKAGE,
        "fail": fail,
        "omit": omit,
        "skip": skip,
        "sensitive": sensitive,
        "exit_code": exit_code,
    }
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        f"P={json.dumps(payload)!r}\n"
        "P=json.loads(P)\n"
        "if len(sys.argv)>1 and sys.argv[1]=='version':\n"
        " print('go version '+P['version']+' linux/amd64'); raise SystemExit(0)\n"
        "if P['sensitive']: print(P['sensitive'])\n"
        "code=P['exit_code']\n"
        "for name in P['tests']:\n"
        " if P['omit'] in (name, 'all'): continue\n"
        " action='pass'\n"
        " if name==P['fail']: action='fail'; code=1\n"
        " if name==P['skip']: action='skip'\n"
        " print(json.dumps({'Action':action,'Package':P['package'],'Test':name}))\n"
        "raise SystemExit(code)\n",
        encoding="utf-8",
    )
    return [os.sys.executable, str(script)]


REPORT = "postgres-multi-node-failover-verification.json"
SYNTHETIC_TEXT = "synthetic-unclassified-data-do-not-persist"


def assert_safe_artifacts(output: Path) -> None:
    assert {path.name for path in output.iterdir()} == {
        REPORT, "postgres-multi-node-failover-verification.md", MODULE.LOG_NAME,
    }
    combined = "\n".join(path.read_text(encoding="utf-8") for path in output.iterdir())
    assert SYNTHETIC_TEXT not in combined
    assert str(output.parent) not in combined
    assert (output / MODULE.LOG_NAME).stat().st_size < 2048


def invoke_cli(output: Path) -> tuple[int, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    args = ["verify", "--out-dir", str(output), "--commit", "a" * 40]
    with patch.object(sys, "argv", args), redirect_stdout(stdout), redirect_stderr(stderr):
        status = MODULE.main()
    return status, stdout.getvalue() + stderr.getvalue()


def test_reject_existing_outputs() -> None:
    with tempfile.TemporaryDirectory() as dirname, dsn(""):
        root = Path(dirname).resolve()
        empty = root / "empty"
        empty.mkdir()
        stale = root / "stale"
        stale.mkdir()
        (stale / REPORT).write_text(SYNTHETIC_TEXT, encoding="utf-8")
        (stale / MODULE.LOG_NAME).write_text(SYNTHETIC_TEXT, encoding="utf-8")
        (root / "alias").symlink_to(stale, target_is_directory=True)
        (root / "dangling").symlink_to(root / "absent", target_is_directory=True)

        with patch.object(MODULE.subprocess, "run", side_effect=AssertionError("output was not owned")):
            for output in (empty, stale, root / "alias", root / "alias" / "nested", root / "dangling"):
                status, messages = invoke_cli(output)
                assert status == 1 and "evidence output directory" in messages
                assert SYNTHETIC_TEXT not in messages
        assert not list(empty.iterdir())
        assert not (root / "absent").exists()
        assert (root / "alias").is_symlink() and (root / "dangling").is_symlink()
        assert {path.name for path in stale.iterdir()} == {REPORT, MODULE.LOG_NAME}
        assert all(path.read_text(encoding="utf-8") == SYNTHETIC_TEXT for path in stale.iterdir())


def test_checkpoint_and_safe_metadata(test_dsn: str) -> None:
    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname).resolve()
        output = root / "out"
        real_run = subprocess.run
        fake = fake_go(root / SYNTHETIC_TEXT, version=f"go1.25.12 {SYNTHETIC_TEXT}", sensitive=SYNTHETIC_TEXT)

        def observe_checkpoint(args, **kwargs):
            checkpoint = json.loads((output / REPORT).read_text(encoding="utf-8"))
            assert checkpoint["commit"] == "a" * 40
            assert checkpoint["result"] == "failed"
            assert "incomplete" in checkpoint["blocker"]
            assert len(checkpoint["checks"]) == 14
            assert all(check["status"] == "failed" for check in checkpoint["checks"])
            return real_run(args, **kwargs)

        with patch.object(MODULE.subprocess, "run", side_effect=observe_checkpoint):
            evidence = MODULE.run_drill(ROOT, output, fake, "a" * 40)
        assert evidence["result"] == "passed"
        assert evidence["go_version"] == "go version go1.25.12"
        assert evidence["test_command"] == [
            "go", "test", "-json", "-count=1", "-run", MODULE.test_regex(), "./internal/lifecycle",
        ]
        assert "go test exit 0" in (output / MODULE.LOG_NAME).read_text(encoding="utf-8")
        assert_safe_artifacts(output)


def test_timeout_keeps_known_partial_outcomes(test_dsn: str) -> None:
    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        output = Path(dirname).resolve() / "out"
        event = {"Action": "fail", "Package": MODULE.PACKAGE, "Test": MODULE.TESTS[0]}
        partial = (json.dumps(event) + "\n" + SYNTHETIC_TEXT + '\n{"Action":').encode()
        version = subprocess.CompletedProcess(["go", "version"], 0, "go version go1.25.12 linux/amd64\n")
        timeout = subprocess.TimeoutExpired(["go", SYNTHETIC_TEXT], 600, output=partial)
        with patch.object(MODULE.subprocess, "run", side_effect=[version, timeout]):
            status, messages = invoke_cli(output)
        assert status == 1 and "timeout: go test" in messages
        assert SYNTHETIC_TEXT not in messages
        report = json.loads((output / REPORT).read_text(encoding="utf-8"))
        assert [test["status"] for test in report["tests"]] == ["fail", "missing", "missing"]
        assert all(check["status"] == "failed" for check in report["checks"])
        assert_safe_artifacts(output)


def test_os_error_is_sanitized(test_dsn: str) -> None:
    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        output = Path(dirname).resolve() / "out"
        with patch.object(MODULE.subprocess, "run", side_effect=OSError(f"{test_dsn} {SYNTHETIC_TEXT}")):
            status, messages = invoke_cli(output)
        assert status == 1 and "execution failed: go version" in messages
        assert SYNTHETIC_TEXT not in messages and test_dsn not in messages
        assert_safe_artifacts(output)


def test_nonzero_without_assertions(test_dsn: str) -> None:
    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname).resolve()
        output = root / "out"
        tool = fake_go(root / "go", omit="all", sensitive=SYNTHETIC_TEXT, exit_code=7)
        report = MODULE.run_drill(ROOT, output, tool, "a" * 40)
        assert report["result"] == "failed"
        assert [test["status"] for test in report["tests"]] == ["missing"] * 3
        assert "go test exit 7" in report["blocker"]
        assert_safe_artifacts(output)


def main() -> None:
    test_dsn = "postgres://operator:secret@localhost:5432/anopki?sslmode=disable"

    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go"), "a" * 40)
        assert evidence["result"] == "passed"
        assert len(evidence["tests"]) == len(MODULE.TESTS)
        assert all(check["status"] == "passed" for check in evidence["checks"])
        combined = "\n".join(path.read_text(encoding="utf-8") for path in (root / "out").iterdir())
        assert test_dsn not in combined
        assert "postgres://" not in combined.lower()

    with tempfile.TemporaryDirectory() as dirname, dsn(""):
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go"), "b" * 40)
        assert evidence["result"] == "failed"
        assert MODULE.DSN_ENV in evidence["blocker"]

    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go", version="go1.23.2"), "c" * 40)
        assert evidence["result"] == "failed"

    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go", fail=MODULE.TESTS[0]), "d" * 40)
        assert evidence["result"] == "failed"
        assert "go test exit 1" in evidence["blocker"]
        assert MODULE.TESTS[0] + "=fail" in evidence["blocker"]
        assert test_dsn not in evidence["blocker"]
        assert MODULE.TESTS[0] + "=fail" in (root / "out" / "postgres-multi-node-failover-verification.md").read_text()

    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go", omit=MODULE.TESTS[1]), "e" * 40)
        assert evidence["result"] == "failed"
        assert MODULE.TESTS[1] + "=missing" in evidence["blocker"]
        assert "go test exit" not in evidence["blocker"]

    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go", skip=MODULE.TESTS[2]), "f" * 40)
        assert evidence["result"] == "failed"
        assert MODULE.TESTS[2] + "=skip" in evidence["blocker"]

    with tempfile.TemporaryDirectory() as dirname, dsn(test_dsn):
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go", sensitive="-----BEGIN " + "PRIVATE KEY-----"), "1" * 40)
        assert evidence["result"] == "failed"
        assert evidence["redaction"]["private_key_markers_found"] is True
        assert evidence["blocker"] == "sensitive command output detected"
        stored = (root / "out" / MODULE.LOG_NAME).read_text(encoding="utf-8")
        assert "PRIVATE KEY" not in stored
        assert test_dsn not in stored

    try:
        MODULE.resolve_commit(ROOT, "bad")
    except MODULE.DrillFailure:
        pass
    else:
        raise AssertionError("invalid commit passed")

    test_reject_existing_outputs()
    test_checkpoint_and_safe_metadata(test_dsn)
    test_timeout_keeps_known_partial_outcomes(test_dsn)
    test_os_error_is_sanitized(test_dsn)
    test_nonzero_without_assertions(test_dsn)

    print("PostgreSQL multi-node failover drill tests passed: 13")


if __name__ == "__main__":
    main()
