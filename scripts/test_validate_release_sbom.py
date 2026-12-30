#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fail-closed regression tests for release CycloneDX dependency inventory."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "validate-release-sbom.py"
SERVICE_VERSION = "v" + (ROOT / "VERSION").read_text(encoding="utf-8").strip()
SERVICE = "github.com/anothel/anopki/service"
VALID = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"tools": {"components": [{"name": "syft", "type": "application", "version": "1.18.1"}]}},
    "components": [
        {"type": "library", "name": "github.com/jackc/pgx/v5", "version": "v5.9.2",
         "purl": "pkg:golang/github.com/jackc/pgx@v5.9.2#v5"},
        {"type": "library", "name": "modernc.org/sqlite", "version": "v1.34.5",
         "purl": "pkg:golang/modernc.org/sqlite@v1.34.5"},
        {"type": "library", "name": SERVICE, "version": SERVICE_VERSION,
         "purl": f"pkg:golang/github.com/anothel/anopki@{SERVICE_VERSION}#service"},
    ],
}


def run_case(payload: object, expected: int, diagnostic: str = "", *, version: str | None = None) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        script = SCRIPT
        if version is not None:
            (root / "VERSION").write_text(version + "\n", encoding="utf-8")
            (root / "service").mkdir()
            (root / "service/go.mod").write_bytes((ROOT / "service/go.mod").read_bytes())
            (root / "scripts").mkdir()
            script = root / "scripts" / SCRIPT.name
            script.write_bytes(SCRIPT.read_bytes())
        path = root / "anopki.sbom.cdx.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(script), str(path)],
            text=True,
            capture_output=True,
            check=False,
        )
    assert result.returncode == expected, result.stderr
    if diagnostic:
        assert diagnostic in result.stderr, result.stderr


def test_valid_inventory_passes() -> None:
    run_case(VALID, 0)


def pinned_inventory(version: str) -> dict:
    current = copy.deepcopy(VALID)
    current["metadata"]["tools"]["components"][0]["version"] = "1.58.0"
    current["components"][2]["version"] = version
    for component in current["components"]:
        component["purl"] = f"pkg:golang/{component['name']}@{component['version']}"
    return current


def test_public_version_contract() -> None:
    valid = ("1.0.0", "0.1.0-alpha.1", "10.20.300-rc.2")
    invalid = ("01.0.0", "1.00.0", "1.0.00", "١.٠.٠", "１.０.０", "1.0.0.0", "1.0.0.42")
    for version in valid + invalid:
        # Keep VERSION, service component and PURL consistent in both Syft formats.
        legacy = copy.deepcopy(VALID)
        legacy["components"][2].update(
            version="v" + version,
            purl=f"pkg:golang/github.com/anothel/anopki@v{version}#service",
        )
        for inventory in (legacy, pinned_inventory("v" + version)):
            if version in valid:
                run_case(inventory, 0, version=version)
            else:
                run_case(inventory, 1, "VERSION must be", version=version)
                run_case(inventory, 1, SERVICE, version="1.0.0")


def test_pinned_syft_and_service_identity() -> None:
    current = pinned_inventory(SERVICE_VERSION)
    run_case(current, 0)
    run_case({**current, "specVersion": "1.7"}, 1, "identity is invalid")
    run_case({**current, "metadata": {}}, 1, "Syft")
    for source in (VALID, current):
        components = source["components"]
        run_case({**source, "components": components[:2]}, 1, SERVICE)
        run_case({**source, "components": components + [components[2]]}, 1, SERVICE)
        for index, key, value in (
            (0, "purl", "pkg:golang/github.com/jackc/pgx/v5@v5.9.20"),
            (1, "version", "v1.34.50"),
            (2, "version", "UNKNOWN"),
            (2, "purl", f"pkg:golang/{SERVICE}@v0.1.0-alpha"),
            (2, "type", "file"),
        ):
            bad = copy.deepcopy(source)
            bad["components"][index][key] = value
            run_case(bad, 1, components[index]["name"])
        bad = copy.deepcopy(source)
        bad["components"][2]["version"] = "v0.1.0-alpha"
        bad["components"][2]["purl"] = components[2]["purl"].replace(SERVICE_VERSION, "v0.1.0-alpha")
        run_case(bad, 1, SERVICE)
    run_case({**current, "components": [VALID["components"][0], *current["components"][1:]]},
             1, "github.com/jackc/pgx/v5")


def test_empty_inventory_fails() -> None:
    run_case({**VALID, "components": []}, 1, "no catalogued dependencies")


def test_non_go_inventory_fails() -> None:
    run_case(
        {**VALID, "components": [{"type": "library", "purl": "pkg:deb/ubuntu/openssl@3"}]},
        1, "missing shipped Go module inventory",
    )


def test_missing_pgx_fails() -> None:
    run_case({**VALID, "components": VALID["components"][1:]}, 1, "github.com/jackc/pgx/v5")


def test_missing_sqlite_fails() -> None:
    pgx, _, service = VALID["components"]
    run_case({**VALID, "components": [pgx, service]}, 1, "modernc.org/sqlite")


def test_pgx_wrong_major_or_purl_fails() -> None:
    wrong = dict(VALID["components"][0])
    wrong["purl"] = "pkg:golang/github.com/jackc/pgx@v4.9.2#v4"
    run_case({**VALID, "components": [wrong, VALID["components"][1]]}, 1, "github.com/jackc/pgx/v5")
    wrong["purl"] = "pkg:golang/github.com/jackc/pgx/v5@v5.9.2"
    run_case({**VALID, "components": [wrong, VALID["components"][1]]}, 1, "github.com/jackc/pgx/v5")


def test_pgx_wrong_name_fails() -> None:
    wrong = dict(VALID["components"][0])
    wrong["name"] = "github.com/jackc/pgx/v4"
    run_case({**VALID, "components": [wrong, VALID["components"][1]]}, 1, "github.com/jackc/pgx/v5")


def test_invalid_format_fails() -> None:
    run_case({**VALID, "bomFormat": "not-CycloneDX"}, 1, "identity is invalid")


def test_invalid_shape_fails() -> None:
    run_case({**VALID, "components": ["invalid"]}, 1, "invalid shape")


def test_missing_file_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(Path(tmp) / "missing.json")],
            text=True,
            capture_output=True,
            check=False,
        )
    assert result.returncode == 1
    assert "missing or invalid release SBOM" in result.stderr


if __name__ == "__main__":
    test_valid_inventory_passes()
    test_public_version_contract()
    test_pinned_syft_and_service_identity()
    test_empty_inventory_fails()
    test_non_go_inventory_fails()
    test_missing_pgx_fails()
    test_missing_sqlite_fails()
    test_pgx_wrong_major_or_purl_fails()
    test_pgx_wrong_name_fails()
    test_invalid_format_fails()
    test_invalid_shape_fails()
    test_missing_file_fails()
    print("release SBOM validator tests ok")
