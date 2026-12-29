#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-checks for release version metadata validation."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "validate-version-metadata.py"


def copy_version_inputs(dst: Path) -> None:
    for name in [
        "VERSION",
        "CMakeLists.txt",
        "src/version.cpp",
        ".github/workflows/release.yml",
    ]:
        target = dst / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)


def run_validator(root: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def test_current_version_metadata_pass() -> None:
    result = run_validator()
    assert result.returncode == 0, result.stderr or result.stdout


def test_prerelease_version_metadata_pass() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        copy_version_inputs(root)
        (root / "VERSION").write_text("0.1.0-alpha.0\n", encoding="utf-8")
        result = run_validator(root)

    assert result.returncode == 0, result.stderr or result.stdout


def test_invalid_version_format_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        copy_version_inputs(root)
        (root / "VERSION").write_text("1.2\n", encoding="utf-8")
        result = run_validator(root)

    assert result.returncode == 1
    assert "VERSION must be MAJOR.MINOR.PATCH with an optional SemVer prerelease" in result.stderr


def test_canonical_versions_pass() -> None:
    for version in [
        "0.0.0",
        "0.1.0-alpha.1",
        "0.1.0-alpha.2",
        "1.0.0",
        "1.2.3",
        "10.20.30",
        "1.0.0-rc.1",
    ]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_version_inputs(root)
            (root / "VERSION").write_text(f"{version}\n", encoding="utf-8")
            result = run_validator(root)
        assert result.returncode == 0, f"{version}: {result.stderr or result.stdout}"


def test_non_canonical_versions_fail() -> None:
    for version in [
        "01.0.0",
        "1.00.0",
        "1.0.00",
        "00.1.2",
        "1.0.0.42",
        "1.0",
        "1.0.0-",
        "v1.0.0",
        "1.0.0+42",
        "\u0660\u0661.\u0660.\u0660",  # Arabic-Indic digits
        "\u0967.\u0966.\u0966",  # Devanagari digits
        "\uff11.\uff10.\uff10",  # Fullwidth digits
    ]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_version_inputs(root)
            (root / "VERSION").write_text(f"{version}\n", encoding="utf-8")
            result = run_validator(root)
        assert result.returncode == 1, f"{version}: {result.stdout or result.stderr}"
        assert "VERSION must be MAJOR.MINOR.PATCH with an optional SemVer prerelease" in result.stderr, version


def test_missing_version_file_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        copy_version_inputs(root)
        (root / "VERSION").unlink()
        result = run_validator(root)

    assert result.returncode == 1
    assert "missing required file: VERSION" in result.stderr


def test_release_workflow_version_drift_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        copy_version_inputs(root)
        release = root / ".github" / "workflows" / "release.yml"
        release.write_text(
            release.read_text(encoding="utf-8").replace("-X main.serviceVersion=${VERSION}", "", 1),
            encoding="utf-8",
        )
        result = run_validator(root)

    assert result.returncode == 1
    assert "-X main.serviceVersion=${VERSION}" in result.stderr


def test_build_number_is_separate_from_public_version() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        copy_version_inputs(root)
        version = root / "VERSION"
        version.write_text("1.0.0\n", encoding="utf-8")
        assert run_validator(root).returncode == 0
        version.write_text("1.0.0.42\n", encoding="utf-8")
        assert run_validator(root).returncode == 1
        version.write_text("1.0.0\n", encoding="utf-8")
        release = root / ".github/workflows/release.yml"
        original = release.read_text(encoding="utf-8")
        for expected, replacement in (
            ("main.serviceBuildNumber=${GITHUB_RUN_NUMBER}", "main.serviceBuildNumber=0"),
            ("main.serviceVersion=${VERSION}", "main.serviceVersion=${VERSION}.${GITHUB_RUN_NUMBER}"),
        ):
            release.write_text(original.replace(expected, replacement, 1), encoding="utf-8")
            result = run_validator(root)
            assert result.returncode == 1 and "serviceBuildNumber" in result.stderr


def main() -> None:
    test_current_version_metadata_pass()
    test_prerelease_version_metadata_pass()
    test_invalid_version_format_fails()
    test_canonical_versions_pass()
    test_non_canonical_versions_fail()
    test_missing_version_file_fails()
    test_release_workflow_version_drift_fails()
    test_build_number_is_separate_from_public_version()
    print("version metadata tests ok")


if __name__ == "__main__":
    main()
