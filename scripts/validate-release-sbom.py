#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Reject release SBOMs missing shipped Go dependency inventory."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = "github.com/anothel/anopki/service"
PGX = "github.com/jackc/pgx/v5"
SQLITE = "modernc.org/sqlite"


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def required_versions() -> dict[str, str]:
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    # Keep the public version contract used by generate-release-metadata.py.
    if not re.fullmatch(
        r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
        version,
    ):
        fail("VERSION must be MAJOR.MINOR.PATCH with an optional SemVer prerelease")
    versions = {SERVICE: "v" + version}
    modules = (ROOT / "service/go.mod").read_text(encoding="utf-8")
    for name in (PGX, SQLITE):
        pins = re.findall(rf"(?m)^[ \t]*{re.escape(name)}[ \t]+(v\S+)", modules)
        if len(pins) != 1 or (name == PGX and not pins[0].startswith("v5.")):
            fail(f"missing or ambiguous release dependency pin: {name}")
        versions[name] = pins[0]
    return versions


def syft_version(data: dict) -> str:
    try:
        tools = data["metadata"]["tools"]["components"]
    except (KeyError, TypeError):
        fail("release SBOM lacks Syft metadata")
    if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
        fail("invalid Syft metadata")
    syft = [t for t in tools if t.get("name") == "syft"]
    if (len(syft) != 1 or syft[0].get("type") != "application"
            or syft[0].get("version") not in ("1.18.1", "1.58.0")):
        fail("unsupported or ambiguous Syft producer")
    return syft[0]["version"]


def module_purl(name: str, version: str, syft: str) -> str:
    # The previous generator represented the last Go path segment as a subpath.
    if syft == "1.18.1" and name in (PGX, SERVICE):
        parent, suffix = name.rsplit("/", 1)
        return f"pkg:golang/{parent}@{version}#{suffix}"
    return f"pkg:golang/{name}@{version}"


def validate(path: Path) -> None:
    try:
        if path.stat().st_size > 25_000_000:
            fail("release SBOM exceeds the size limit")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail(f"missing or invalid release SBOM: {exc}")
    if (
        not isinstance(data, dict)
        or data.get("bomFormat") != "CycloneDX"
        or data.get("specVersion") != "1.6"
    ):
        fail("release SBOM identity is invalid")
    components = data.get("components")
    if not isinstance(components, list) or not components:
        fail("release SBOM has no catalogued dependencies")
    if not all(isinstance(component, dict) for component in components):
        fail("release SBOM components have invalid shape")
    producer = syft_version(data)
    missing = []
    for name, version in required_versions().items():
        entries = [c for c in components if c.get("name") == name]
        if (len(entries) != 1 or entries[0].get("type") != "library"
                or entries[0].get("version") != version
                or entries[0].get("purl") != module_purl(name, version, producer)):
            missing.append(name)
    if missing:
        fail("release SBOM missing shipped Go module inventory: " + ", ".join(missing))
    print(f"release SBOM ok: {len(components)} components")


def main() -> None:
    if len(sys.argv) != 2:
        fail("usage: validate-release-sbom.py path/to/anopki.sbom.cdx.json")
    validate(Path(sys.argv[1]))


if __name__ == "__main__":
    main()
