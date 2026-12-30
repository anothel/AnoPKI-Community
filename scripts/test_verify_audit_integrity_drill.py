#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-checks for the Audit hash-chain integrity verification drill."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "verify-audit-integrity-drill.py"
SPEC = importlib.util.spec_from_file_location("audit_integrity_drill", RUNNER)
if SPEC is None or SPEC.loader is None:
    raise SystemExit("unable to load Audit integrity drill")
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def fake_go(
    path: Path,
    *,
    version: str = "go1.25.12",
    failing_test: str = "",
    omitted_test: str = "",
    postgres_status: str = "pass",
    sensitive_output: str = "",
    exit_code: int = 0,
    incomplete: bool = False,
) -> list[str]:
    baseline_events = []
    for package, test in MODULE.BASELINE_TESTS:
        if test == omitted_test:
            continue
        baseline_events.append(
            json.dumps(
                {
                    "Action": "fail" if test == failing_test else "pass",
                    "Package": package,
                    "Test": test,
                }
            )
        )
    postgres_action = postgres_status
    postgres_event = json.dumps(
        {
            "Action": postgres_action,
            "Package": MODULE.POSTGRES_TEST[0],
            "Test": MODULE.POSTGRES_TEST[1],
        }
    )
    for package in sorted({package for package, _ in MODULE.BASELINE_TESTS}):
        if not incomplete:
            baseline_events.append(json.dumps({"Action": "fail" if failing_test else "pass", "Package": package}))
    baseline_output = "\n".join(baseline_events)
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"if sys.argv[1] == 'version': print('go version {version} linux/amd64'); raise SystemExit(0)\n"
        "if sys.argv[1] == 'test':\n"
        "    command = ' '.join(sys.argv)\n"
        f"    if 'TestPostgresIntegrationRepositoryParity' in command: print({postgres_event!r}); print({json.dumps({"Action": postgres_status, "Package": MODULE.POSTGRES_TEST[0]})!r}); print(__import__('os').environ.get('ANOPKI_POSTGRES_TEST_DSN', '')); raise SystemExit({0 if postgres_status == 'pass' else 1})\n"
        f"    print({baseline_output!r}); print({sensitive_output!r}); raise SystemExit({1 if failing_test else exit_code})\n"
        "raise SystemExit(2)\n",
        encoding="utf-8",
    )
    return [sys.executable, str(path)]


def check_result_consistency(output_dir: Path, evidence: dict) -> None:
    MODULE.validate_evidence(output_dir)
    postgres_stage = {"status": "passed", "exit_code": 0, "packages": [
        {"package": MODULE.POSTGRES_TEST[0], "status": "pass"},
    ]}
    cases = {
        "unknown result": (("result",), "not_run"),
        "missing commit": (("commit",), "unavailable"),
        "missing Go version": (("go_version",), "unavailable"),
        "unsupported Go version": (("go_version",), "go version go1.25.10"),
        "wrong minimum Go version": (("minimum_go_version",), "unavailable"),
        "missing test commands": (("test_commands",), {"baseline": [], "postgres": []}),
        "empty test inventory": (("tests",), []),
        "missing PostgreSQL test record": (("tests",), evidence["tests"][:-1]),
        "duplicate test": (("tests", 1), evidence["tests"][0]),
        "failed baseline test": (("tests", 0, "status"), "fail"),
        "skipped baseline test": (("tests", 0, "status"), "skip"),
        "empty check inventory": (("checks",), []),
        "duplicate check": (("checks", 1), evidence["checks"][0]),
        "failed check": (("checks", 0, "status"), "failed"),
        "missing toolchain stage": (("stages",), {
            name: record for name, record in evidence["stages"].items() if name != "toolchain"
        }),
        "nonzero toolchain exit": (("stages", "toolchain", "exit_code"), 1),
        "nonzero baseline exit": (("stages", "baseline", "exit_code"), 7),
        "missing baseline exit": (("stages", "baseline", "exit_code"), None),
        "incomplete baseline stage": (("stages", "baseline", "status"), "incomplete"),
        "missing baseline terminal packages": (("stages", "baseline", "packages"), []),
        "failed baseline terminal package": (("stages", "baseline", "packages", 0, "status"), "fail"),
        "duplicate baseline terminal package": (("stages", "baseline", "packages", 1),
                                                evidence["stages"]["baseline"]["packages"][0]),
        "redaction flag": (("redaction", "raw_key_references_in_evidence"), True),
        "contradictory blocker": (("blocker",), "execution incomplete"),
    }
    if evidence["postgres_required"]:
        cases.update({
            "missing required PostgreSQL stage": (("stages",), {
                name: record for name, record in evidence["stages"].items() if name != "postgres"
            }),
            "nonzero PostgreSQL exit": (("stages", "postgres", "exit_code"), 7),
            "missing PostgreSQL terminal package": (("stages", "postgres", "packages"), []),
            "required PostgreSQL test not run": (("tests", -1, "status"), "not_run"),
            "required PostgreSQL check not run": (("checks", -2, "status"), "not_run"),
        })
    else:
        cases.update({
            "unexpected optional PostgreSQL stage": (("stages",), {**evidence["stages"], "postgres": postgres_stage}),
            "optional PostgreSQL test claimed pass": (("tests", -1, "status"), "pass"),
            "optional PostgreSQL check claimed pass": (("checks", -2, "status"), "passed"),
        })

    report = output_dir / "audit-integrity-verification.json"
    accepted = []
    for label, (path, value) in cases.items():
        altered = deepcopy(evidence)
        target = altered
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        report.write_text(json.dumps(altered), encoding="utf-8")
        try:
            MODULE.validate_evidence(output_dir)
        except MODULE.DrillFailure:
            continue
        accepted.append(label)
    assert not accepted, "accepted contradictory evidence: " + ", ".join(accepted)


def main() -> None:
    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go"), "a" * 40)
        assert evidence["result"] == "passed"
        assert evidence["checks"][-2]["status"] == "not_run"
        written = json.loads((root / "out" / "audit-integrity-verification.json").read_text(encoding="utf-8"))
        assert len(written["checks"]) == len(MODULE.EXPECTED_CHECKS)
        check_result_consistency(root / "out", evidence)

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        old = MODULE.os.environ.get(MODULE.POSTGRES_DSN_ENV)
        MODULE.os.environ[MODULE.POSTGRES_DSN_ENV] = "postgres://redacted"
        try:
            evidence = MODULE.run_drill(
                ROOT,
                root / "out",
                fake_go(root / "go"),
                "b" * 40,
                require_postgres=True,
            )
        finally:
            if old is None:
                MODULE.os.environ.pop(MODULE.POSTGRES_DSN_ENV, None)
            else:
                MODULE.os.environ[MODULE.POSTGRES_DSN_ENV] = old
        assert evidence["result"] == "passed"
        assert evidence["checks"][-2]["status"] == "passed"
        serialized = (root / "out" / "audit-integrity-verification.json").read_text(encoding="utf-8")
        postgres_log = serialized
        assert "postgres://redacted" not in serialized
        assert "postgres://redacted" not in postgres_log
        assert not list((root / "out").glob("*.log"))
        check_result_consistency(root / "out", evidence)

    with tempfile.TemporaryDirectory() as dirname:
        out = Path(dirname)
        evidence = MODULE.evidence_template("unavailable", True)
        evidence["stages"]["toolchain"] = {"status": "running", "exit_code": None, "packages": []}
        evidence["blocker"] = "execution incomplete"
        MODULE.write_evidence(out, evidence)
        MODULE.validate_evidence(out)

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        evidence = MODULE.run_drill(
            ROOT,
            root / "out",
            fake_go(root / "go", version="go1.23.2"),
            "c" * 40,
        )
        assert evidence["result"] == "failed"
        assert not evidence["tests"]

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        evidence = MODULE.run_drill(
            ROOT,
            root / "out",
            fake_go(root / "go", failing_test=MODULE.BASELINE_TESTS[0][1]),
            "d" * 40,
        )
        assert evidence["result"] == "failed"

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        evidence = MODULE.run_drill(
            ROOT,
            root / "out",
            fake_go(root / "go", omitted_test=MODULE.BASELINE_TESTS[1][1]),
            "e" * 40,
        )
        assert evidence["result"] == "failed"

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        old = MODULE.os.environ.get(MODULE.POSTGRES_DSN_ENV)
        MODULE.os.environ[MODULE.POSTGRES_DSN_ENV] = "postgres://redacted"
        try:
            evidence = MODULE.run_drill(
                ROOT,
                root / "out",
                fake_go(root / "go", postgres_status="fail"),
                "f" * 40,
                require_postgres=True,
            )
        finally:
            if old is None:
                MODULE.os.environ.pop(MODULE.POSTGRES_DSN_ENV, None)
            else:
                MODULE.os.environ[MODULE.POSTGRES_DSN_ENV] = old
        assert evidence["result"] == "failed"

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        evidence = MODULE.run_drill(
            ROOT,
            root / "out",
            fake_go(root / "go", sensitive_output="-----BEGIN " + "PRIVATE KEY-----"),
            "1" * 40,
        )
        assert evidence["result"] == "failed"
        assert evidence["redaction"]["private_key_markers_found"] is True
        assert evidence["checks"][-1]["status"] == "failed"

    for options, expected in [
        ({"failing_test": MODULE.BASELINE_TESTS[0][1]}, "failed"),
        ({"omitted_test": MODULE.BASELINE_TESTS[1][1]}, "missing"),
        ({"exit_code": 7}, "nonzero_exit"),
        ({"incomplete": True}, "incomplete"),
    ]:
        with tempfile.TemporaryDirectory() as dirname:
            root = Path(dirname)
            evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go", **options), "a" * 40)
            written = json.loads((root / "out" / "audit-integrity-verification.json").read_text())
            assert written["result"] == "failed"
            assert written["stages"]["baseline"]["status"] == expected
            assert written["stages"]["baseline"]["exit_code"] == options.get("exit_code", 1 if "failing_test" in options else 0)
            assert not list((root / "out").glob("*.log"))

    for secret in ["password=hunter2", "Authorization: Bearer secret", "token=abc", "postgresql://user:pass@host/db", "-----BEGIN " + "PRIVATE KEY-----"]:
        with tempfile.TemporaryDirectory() as dirname:
            root = Path(dirname)
            evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go", sensitive_output=secret), "a" * 40)
            assert evidence["result"] == "failed"
            assert evidence["redaction"]["sensitive_values_in_evidence"]
            assert all(secret not in p.read_text() for p in (root / "out").iterdir())
            MODULE.validate_evidence(root / "out")
            report = root / "out" / "audit-integrity-verification.json"
            report.write_text(report.read_text().replace('"blocker":', '"injected": "unknown-secret", "blocker":'))
            try:
                MODULE.validate_evidence(root / "out")
            except MODULE.DrillFailure:
                pass
            else:
                raise AssertionError("untrusted evidence accepted")

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        evidence = MODULE.run_drill(ROOT, root / "out", [str(root / "missing-go")], "a" * 40)
        assert evidence["result"] == "failed"
        assert evidence["stages"]["toolchain"]["status"] == "setup_error"

    try:
        MODULE.resolve_commit(ROOT, "bad")
    except MODULE.DrillFailure:
        pass
    else:
        raise AssertionError("invalid commit passed")

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        MODULE.run_drill(ROOT, root / "out", fake_go(root / "go"), "a" * 40)
        report = root / "out" / "audit-integrity-verification.json"
        value = json.loads(report.read_text())
        value["blocker"] = 98765432100123456789
        report.write_text(json.dumps(value))
        try:
            MODULE.validate_evidence(root / "out")
        except MODULE.DrillFailure:
            pass
        else:
            raise AssertionError("numeric payload accepted")

    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        out = root / "out"
        MODULE.run_drill(ROOT, out, fake_go(root / "go", exit_code=7), "a" * 40)
        import subprocess
        result = subprocess.run([sys.executable, str(RUNNER), "--validate-evidence", "--out-dir", str(out)], capture_output=True)
        assert result.returncode == 0
        assert json.loads((out / "audit-integrity-verification.json").read_text())["stages"]["baseline"]["exit_code"] == 7
        (out / "audit-integrity-verification.json").unlink()
        result = subprocess.run([sys.executable, str(RUNNER), "--validate-evidence", "--out-dir", str(out)], capture_output=True)
        assert result.returncode != 0

    # Exercise the real runner through the release archive consumer.
    import tarfile
    release_spec = importlib.util.spec_from_file_location("release_artifacts", ROOT / "scripts/validate-release-artifacts.py")
    release = importlib.util.module_from_spec(release_spec)
    release_spec.loader.exec_module(release)
    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        old = MODULE.os.environ.get(MODULE.POSTGRES_DSN_ENV)
        MODULE.os.environ[MODULE.POSTGRES_DSN_ENV] = "postgres://redacted"
        try:
            evidence = MODULE.run_drill(ROOT, root / "out", fake_go(root / "go"), "a" * 40, require_postgres=True)
        finally:
            if old is None:
                MODULE.os.environ.pop(MODULE.POSTGRES_DSN_ENV, None)
            else:
                MODULE.os.environ[MODULE.POSTGRES_DSN_ENV] = old
        assert evidence["result"] == "passed"
        assert b"\r" not in (root / "out" / "audit-integrity-verification.md").read_bytes()
        with tarfile.open(root / release.AUDIT_INTEGRITY_EVIDENCE_NAME, "w:gz") as archive:
            for report in (root / "out").iterdir():
                archive.add(report, arcname=report.name)
        import shlex
        release_workflow = (ROOT / ".github/workflows/release.yml").read_text()
        tar_line = next(line.strip() for line in release_workflow.splitlines() if "tar -czf dist/anopki-audit-integrity-verification.tar.gz" in line)
        # Tokenize the POSIX workflow before inserting native paths with spaces or backslashes.
        paths = {
            "dist/anopki-audit-integrity-verification.tar.gz": str(root / release.AUDIT_INTEGRITY_EVIDENCE_NAME),
            ".tmp/release-audit-integrity-evidence": str(root / "out"),
        }
        args = shlex.split(tar_line)
        assert paths.keys() <= set(args)
        command = [paths.get(arg, arg) for arg in args]
        assert subprocess.run(command, capture_output=True).returncode == 0
        _, accepted = release.require_audit_integrity_evidence_archive(root)
        assert accepted["commit"] == "a" * 40
        for kind in ("nonzero", "incomplete", "unknown_field", "unsafe_markdown"):
            altered = json.loads(json.dumps(evidence))
            markdown = (root / "out" / "audit-integrity-verification.md").read_text()
            if kind == "nonzero":
                altered["stages"]["baseline"]["exit_code"] = 7
            elif kind == "incomplete":
                altered["stages"]["postgres"]["packages"] = []
            elif kind == "unknown_field":
                altered["unexpected"] = "passed"
            else:
                markdown += "token=private-value"
            (root / "out" / "audit-integrity-verification.json").write_text(json.dumps(altered))
            (root / "out" / "audit-integrity-verification.md").write_bytes(markdown.encode("utf-8"))
            with tarfile.open(root / release.AUDIT_INTEGRITY_EVIDENCE_NAME, "w:gz") as archive:
                for report in (root / "out").iterdir():
                    archive.add(report, arcname=report.name)
            try:
                release.require_audit_integrity_evidence_archive(root)
            except SystemExit:
                pass
            else:
                raise AssertionError("unsafe schema 2 release accepted: " + kind)

    workflow = (ROOT / ".github/workflows/ci.yml").read_text().split("  audit-integrity-drill:", 1)[1].split("  authorization-boundary-drill:", 1)[0]
    assert "--validate-evidence" in workflow
    assert "steps.audit-evidence.outcome == 'success'" in workflow
    assert "if: ${{ !cancelled() }}" in workflow
    assert "path: |" in workflow
    assert "audit-integrity-verification.json" in workflow
    assert "audit-integrity-verification.md" in workflow

    print("Audit integrity drill self-checks passed (success, failure, missing, exit, incomplete, secrets, setup, validation)")


if __name__ == "__main__":
    main()
