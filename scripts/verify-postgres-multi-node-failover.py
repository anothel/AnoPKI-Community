#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run exact-commit PostgreSQL multi-node failover and traffic-shift evidence."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / ".tmp" / "postgres-multi-node-failover-evidence"
MINIMUM_GO_VERSION = (1, 25, 11)
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
GO_VERSION_RE = re.compile(r"^go version go([0-9]{1,3})\.([0-9]{1,3})(?:\.([0-9]{1,3}))?(?=\s|$)", re.MULTILINE)
PACKAGE = "github.com/anothel/anopki/service/internal/lifecycle"
LOG_NAME = "postgres-multi-node-failover-test.log"
DSN_ENV = "ANOPKI_POSTGRES_FAILOVER_DSN"

TESTS = (
    "TestPostgresMultiNodeIssuanceFailoverIntegration",
    "TestPostgresMultiNodeCRLFailoverIntegration",
    "TestPostgresMultiNodeOutboxTrafficShiftIntegration",
)

EXPECTED_CHECKS = (
    "independent-postgres-node-connections",
    "issuance-active-lease-not-stolen",
    "issuance-expired-lease-takeover",
    "issuance-stale-writer-cas-rejected",
    "issuance-finalization-idempotent-without-resign",
    "crl-active-lease-not-stolen",
    "crl-expired-lease-takeover",
    "crl-stale-completion-cas-rejected",
    "crl-numbering-contiguous-after-failover",
    "outbox-active-lease-not-stolen",
    "outbox-expired-lease-traffic-shift",
    "outbox-stale-completion-cas-rejected",
    "outbox-exactly-once-handler-and-attempt",
    "sensitive-evidence-exclusion",
)

FORBIDDEN_TEXT = (
    "postgres://",
    "postgresql://",
    "password=",
    "pgpassword",
    "file:local-dev-only",
    '"key_ref"',
    '"private_key"',
    '"credential"',
    "-----begin private key-----",
    "-----begin encrypted private key-----",
)


class FailureReason(Enum):
    OUTPUT_DIRECTORY = "setup: evidence output directory must be new and symlink-free"
    EVIDENCE_WRITE = "evidence write failed"
    COMMIT_INVALID = "setup: commit must be an exact lowercase 40-character SHA"
    COMMIT_UNAVAILABLE = "setup: exact Community commit is required"
    DSN_REQUIRED = f"setup: {DSN_ENV} is required"
    GO_VERSION_FAILED = "setup: Go executable failed"
    GO_VERSION_INVALID = "setup: unable to parse Go version"
    GO_VERSION_TOO_OLD = "setup: Go 1.25.11 or newer is required"
    SENSITIVE_OUTPUT = "sensitive command output detected"


class DrillFailure(RuntimeError):
    """Raised when PostgreSQL failover evidence cannot be created safely."""

    def __init__(self, reason: FailureReason):
        super().__init__(reason.value)
        self.reason = reason


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def resolve_commit(root: Path, explicit: str) -> str:
    if explicit:
        value = explicit.lower()
        if not COMMIT_RE.fullmatch(value):
            raise DrillFailure(FailureReason.COMMIT_INVALID)
        return value
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            errors="replace",
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    value = result.stdout.strip().lower()
    if result.returncode == 0 and COMMIT_RE.fullmatch(value):
        return value
    return "unavailable"


def has_sensitive_output(evidence: dict[str, Any], output: str, dsn: str) -> bool:
    lowered = output.lower()
    flags = {
        "postgres_dsn_found": bool(dsn and dsn.lower() in lowered) or "postgres://" in lowered or "postgresql://" in lowered,
        "database_credentials_found": any(value in lowered for value in ("password=", "pgpassword")),
        "raw_key_references_found": "file:local-dev-only" in lowered or '"key_ref"' in lowered,
        "private_key_markers_found": any(value in lowered for value in ("-----begin private key-----", "-----begin encrypted private key-----")),
    }
    evidence["redaction"].update(flags)
    return any(flags.values()) or any(forbidden in lowered for forbidden in FORBIDDEN_TEXT)


def parse_test_events(output: str) -> dict[str, str]:
    observed: dict[str, str] = {}
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        action = event.get("Action")
        package = event.get("Package")
        test = event.get("Test")
        if action in ("pass", "fail", "skip") and package == PACKAGE and test in TESTS:
            observed[test] = action
    return observed


def test_outcomes(output: str) -> list[dict[str, str]]:
    observed = parse_test_events(output)
    return [{"package": PACKAGE, "name": name, "status": observed.get(name, "missing")} for name in TESTS]


def test_regex() -> str:
    return "^(" + "|".join(re.escape(name) for name in TESTS) + ")$"


def go_command(go_executable: str | list[str], *arguments: str) -> list[str]:
    prefix = [go_executable] if isinstance(go_executable, str) else go_executable
    return [*prefix, *arguments]


def command(go_executable: str | list[str]) -> list[str]:
    return go_command(go_executable, "test", "-json", "-count=1", "-run", test_regex(), "./internal/lifecycle")


def evidence_template(commit: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "evidence_type": "community_postgres_multi_node_failover_drill",
        "product": "AnoPKI",
        "edition": "community",
        "product_profile": "community-openssl",
        "commit": commit,
        "minimum_go_version": "1.25.11",
        "postgres_required": True,
        "started_at": utc_now(),
        "completed_at": utc_now(),
        "result": "failed",
        "go_version": "unavailable",
        "test_command": [],
        "tests": test_outcomes(""),
        "checks": [{"name": name, "status": "failed"} for name in EXPECTED_CHECKS],
        "redaction": {
            "postgres_dsn_found": False,
            "database_credentials_found": False,
            "raw_key_references_found": False,
            "private_key_markers_found": False,
        },
        "blocker": "incomplete: Go verification did not finish",
    }


def write_evidence(output_dir: Path, evidence: dict[str, Any], process_exit: str = "unavailable") -> None:
    evidence["completed_at"] = utc_now()
    serialized = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    lines = [
        "# AnoPKI Community PostgreSQL Multi-Node Failover Evidence",
        "",
        f"- Result: `{evidence['result']}`",
        f"- Commit: `{evidence['commit']}`",
        f"- Go: `{evidence['go_version']}`",
        "- PostgreSQL: `required`",
        "",
        "## Checks",
        "",
    ]
    lines.extend(f"- `{check['name']}`: `{check['status']}`" for check in evidence["checks"])
    if evidence["blocker"]:
        lines.extend(["", "## Blocker", "", f"`{evidence['blocker']}`"])
    markdown = "\n".join(lines) + "\n"
    summary = [
        f"result: {evidence['result']}",
        f"package: {PACKAGE}",
        f"process exit: {process_exit}",
        *(f"{test['name']}={test['status']}" for test in evidence["tests"]),
    ]
    if evidence["blocker"]:
        summary.append(f"blocker: {evidence['blocker']}")
    log = "\n".join(summary) + "\n"
    combined = (serialized + markdown + log).lower()
    if any(forbidden in combined for forbidden in FORBIDDEN_TEXT):
        raise DrillFailure(FailureReason.SENSITIVE_OUTPUT)

    # Publish the JSON result last so interruption leaves the failed checkpoint.
    try:
        for name, content in (
            (LOG_NAME, log),
            ("postgres-multi-node-failover-verification.md", markdown),
            ("postgres-multi-node-failover-verification.json", serialized),
        ):
            temporary = output_dir / f".{name}.tmp"
            with temporary.open("x", encoding="utf-8") as stream:
                stream.write(content)
            temporary.replace(output_dir / name)
    except OSError:
        raise DrillFailure(FailureReason.EVIDENCE_WRITE) from None


def run_drill(root: Path, output_dir: Path, go_executable: str | list[str], commit: str) -> dict[str, Any]:
    output_dir = output_dir.absolute()
    try:
        if any(path.is_symlink() for path in (output_dir, *output_dir.parents)):
            raise DrillFailure(FailureReason.OUTPUT_DIRECTORY)
        output_dir.mkdir(parents=True, mode=0o700)
    except OSError:
        raise DrillFailure(FailureReason.OUTPUT_DIRECTORY) from None

    evidence = evidence_template("unavailable")
    try:
        evidence["commit"] = resolve_commit(root, commit)
    except DrillFailure as exc:
        evidence["blocker"] = exc.reason.value
        write_evidence(output_dir, evidence)
        return evidence
    write_evidence(output_dir, evidence)

    dsn = os.environ.get(DSN_ENV, "").strip()
    environment = os.environ.copy()
    environment["GOTOOLCHAIN"] = "local"
    environment["GOCACHE"] = str(root / ".tmp" / "go-cache" / "postgres-multi-node-failover-build")
    environment["GOMODCACHE"] = str(root / ".tmp" / "go-cache" / "postgres-multi-node-failover-mod")
    stage = "setup"
    process_exit = "unavailable"
    try:
        if not dsn:
            raise DrillFailure(FailureReason.DSN_REQUIRED)
        if evidence["commit"] == "unavailable":
            raise DrillFailure(FailureReason.COMMIT_UNAVAILABLE)
        Path(environment["GOCACHE"]).mkdir(parents=True, exist_ok=True)
        Path(environment["GOMODCACHE"]).mkdir(parents=True, exist_ok=True)

        stage = "go version"
        version_result = subprocess.run(
            go_command(go_executable, "version"),
            cwd=root / "service",
            env=environment,
            text=True,
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )
        process_exit = f"go version exit {version_result.returncode}"
        if has_sensitive_output(evidence, version_result.stdout, dsn):
            raise DrillFailure(FailureReason.SENSITIVE_OUTPUT)
        if version_result.returncode:
            raise DrillFailure(FailureReason.GO_VERSION_FAILED)
        version = GO_VERSION_RE.search(version_result.stdout)
        if not version:
            raise DrillFailure(FailureReason.GO_VERSION_INVALID)
        evidence["go_version"] = version.group(0)
        if tuple(int(part or 0) for part in version.groups()) < MINIMUM_GO_VERSION:
            raise DrillFailure(FailureReason.GO_VERSION_TOO_OLD)

        stage = "go test"
        process_exit = "unavailable"
        evidence["test_command"] = command("go")
        result = subprocess.run(
            command(go_executable),
            cwd=root / "service",
            env=environment,
            text=True,
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=600,
            check=False,
        )
        process_exit = f"go test exit {result.returncode}"
        evidence["tests"] = test_outcomes(result.stdout)
        if has_sensitive_output(evidence, result.stdout, dsn):
            raise DrillFailure(FailureReason.SENSITIVE_OUTPUT)
        failures = [f"{test['name']}={test['status']}" for test in evidence["tests"] if test["status"] != "pass"]
        reasons = [process_exit] if result.returncode else []
        if failures:
            reasons.append("test outcomes: " + ", ".join(failures))
        evidence["blocker"] = "; ".join(reasons)
        if not reasons:
            evidence["result"] = "passed"
            for check in evidence["checks"]:
                check["status"] = "passed"
    except subprocess.TimeoutExpired as exc:
        output = exc.output or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        if stage == "go test":
            evidence["tests"] = test_outcomes(output)
        sensitive = has_sensitive_output(evidence, output, dsn)
        evidence["blocker"] = f"timeout: {stage}"
        if sensitive:
            evidence["blocker"] += f"; {FailureReason.SENSITIVE_OUTPUT.value}"
    except (OSError, subprocess.SubprocessError, ValueError):
        evidence["blocker"] = f"execution failed: {stage}"
    except DrillFailure as exc:
        evidence["blocker"] = exc.reason.value

    write_evidence(output_dir, evidence, process_exit)
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--go", default="go")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--commit", default="")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    if args.list:
        cmd = command(args.go)
        print(subprocess.list2cmdline(cmd) if os.name == "nt" else shlex.join(cmd))
        return 0
    try:
        evidence = run_drill(ROOT, args.out_dir, args.go, args.commit)
    except DrillFailure as exc:
        print(f"PostgreSQL multi-node failover drill failed: {exc.reason.value}", file=sys.stderr)
        return 1
    if evidence["result"] == "passed":
        print(f"PostgreSQL multi-node failover drill passed: {len(EXPECTED_CHECKS)} checks")
        return 0
    print(f"PostgreSQL multi-node failover drill failed: {evidence['blocker']}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
