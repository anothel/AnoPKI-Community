#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-checks for Community release metadata generation."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "generate-release-metadata.py"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
DEFAULT_VERSION = "0.1.0-alpha.0"
VALID_VERSIONS = (
    "0.0.0",
    "0.1.0-alpha.1",
    "0.1.0-alpha.2",
    "1.0.0",
    "1.2.3",
    "10.20.30",
    "1.0.0-rc.1",
)
INVALID_VERSIONS = (
    "01.0.0",
    "1.00.0",
    "1.0.00",
    "00.1.2",
    "1.0.0.42",
    "1.0",
    "1.0.0-",
    "v1.0.0",
    "1.0.0+42",
    "\u0660\u0661.\u0660.\u0660",
    "\u0967.\u0966.\u0966",
    "\uff11.\uff10.\uff10",
)


def backend_info() -> dict[str, object]:
    return {
        "product_profile": "community-openssl",
        "edition": "community",
        "selected_backend": "openssl",
        "fallback_enabled": False,
        "backend_id": "openssl",
        "backend_dependency": "OpenSSL",
        "backend_version": "3.5.5",
        "backend_readiness": "ready",
        "backend_capabilities": [
            "csr_inspect",
            "certificate_issue",
            "crl_generate",
            "crl_inspect",
            "ocsp_request_inspect",
            "ocsp_issuer_inspect",
            "ocsp_response_generate",
            "ocsp_responder_validate",
        ],
        "backend_abi_version": 1,
        "backend_build_fingerprint": "test-build",
    }


def run_generator_details(
    info: dict[str, object],
    *,
    version: str = DEFAULT_VERSION,
    commit: str = COMMIT,
) -> tuple[subprocess.CompletedProcess[str], dict[str, object] | None, bool, list[str]]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        backend = root / "backend.json"
        output = root / "release.json"
        backend.write_text(json.dumps(info), encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--backend-info",
                str(backend),
                "--out",
                str(output),
                "--version",
                version,
                "--commit",
                commit,
                "--build-time",
                "2026-07-17T01:02:03Z",
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        output_exists = output.exists()
        payload = json.loads(output.read_text(encoding="utf-8")) if output.is_file() else None
        extra_entries = sorted(path.name for path in root.iterdir() if path.name not in {"backend.json", "release.json"})
        return result, payload, output_exists, extra_entries


def run_generator(
    info: dict[str, object],
    *,
    version: str = DEFAULT_VERSION,
    commit: str = COMMIT,
) -> tuple[subprocess.CompletedProcess[str], dict[str, object] | None]:
    result, payload, _, _ = run_generator_details(info, version=version, commit=commit)
    return result, payload


def test_valid_metadata_passes() -> None:
    result, payload = run_generator(backend_info())
    assert result.returncode == 0, result.stderr or result.stdout
    assert payload is not None
    assert payload["product_profile"] == "community-openssl"
    assert payload["selected_backend"] == "openssl"
    assert payload["fallback_enabled"] is False
    assert payload["fallback_used"] is False
    assert payload["key_provider_policy"]["supported_classes"] == ["file"]
    assert payload["key_provider_policy"]["file_provider_allowed_in_production"] is False
    assert payload["production_ready"] is False


def test_unknown_backend_field_fails() -> None:
    info = backend_info()
    info["key_ref"] = "/secret/issuer.key"
    result, payload = run_generator(info)
    assert result.returncode == 1
    assert payload is None
    assert "unknown fields" in result.stderr


def test_fallback_enabled_fails() -> None:
    info = backend_info()
    info["fallback_enabled"] = True
    result, _ = run_generator(info)
    assert result.returncode == 1
    assert "fallback_enabled=false" in result.stderr


def test_missing_capability_fails() -> None:
    info = backend_info()
    info["backend_capabilities"] = ["csr_inspect"]
    result, _ = run_generator(info)
    assert result.returncode == 1
    assert "capabilities missing" in result.stderr


def test_wrong_profile_fails() -> None:
    info = backend_info()
    info["product_profile"] = "enterprise-openssl"
    result, _ = run_generator(info)
    assert result.returncode == 1
    assert "community-openssl" in result.stderr


def test_non_exact_commit_fails() -> None:
    result, _ = run_generator(backend_info(), commit="main")
    assert result.returncode == 1
    assert "40-character" in result.stderr


def test_valid_canonical_versions_pass() -> None:
    for version in VALID_VERSIONS:
        result, payload = run_generator(backend_info(), version=version)
        assert result.returncode == 0, (version, result.stderr or result.stdout)
        assert payload is not None, version
        assert payload["version"] == version, version
        assert payload["schema_version"] == 1, version


def test_invalid_versions_rejected_without_output() -> None:
    for version in INVALID_VERSIONS:
        result, payload, output_exists, extra_entries = run_generator_details(backend_info(), version=version)
        assert result.returncode == 1, (version, result.stdout, result.stderr)
        assert result.stderr.strip() == "version must be SemVer with an optional prerelease", (version, result.stderr)
        assert payload is None, version
        assert output_exists is False, version
        assert extra_entries == [], (version, extra_entries)


def main() -> None:
    test_valid_metadata_passes()
    test_unknown_backend_field_fails()
    test_fallback_enabled_fails()
    test_missing_capability_fails()
    test_wrong_profile_fails()
    test_non_exact_commit_fails()
    test_valid_canonical_versions_pass()
    test_invalid_versions_rejected_without_output()
    print("release metadata generator tests ok")


if __name__ == "__main__":
    main()
