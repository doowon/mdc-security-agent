"""Minimal SBOM extraction from the merged (final) image filesystem.

Recognised package sources:

* Debian/Ubuntu ``var/lib/dpkg/status`` (and ``status.d/*`` used by distroless)
* Alpine ``lib/apk/db/installed``
* Python ``*.dist-info/METADATA`` and ``*.egg-info/PKG-INFO``
* Node.js ``node_modules/<pkg>/package.json``

Output can be exported as CycloneDX 1.5 JSON.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any

from .image import ImageArchive

PY_META = re.compile(r"(^|/)[^/]+\.(dist-info/METADATA|egg-info/PKG-INFO)$")
NPM_PKG = re.compile(r"(^|/)node_modules/(@[^/]+/)?[^/]+/package\.json$")


@dataclass(frozen=True)
class Component:
    name: str
    version: str
    ecosystem: str  # deb | apk | pypi | npm
    source_path: str = ""
    distro: str = ""

    @property
    def purl(self) -> str:
        name = self.name.lower() if self.ecosystem == "pypi" else self.name
        if self.ecosystem in ("deb", "apk"):
            ns = self.distro or ("debian" if self.ecosystem == "deb" else "alpine")
            return f"pkg:{self.ecosystem}/{ns}/{name}@{self.version}"
        return f"pkg:{self.ecosystem}/{name}@{self.version}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["purl"] = self.purl
        return d


def parse_dpkg_status(text: str) -> list[tuple[str, str]]:
    out = []
    for block in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if ":" in line and not line.startswith(" "):
                k, _, v = line.partition(":")
                fields[k.strip()] = v.strip()
        if "Package" in fields and "Version" in fields:
            status = fields.get("Status", "install ok installed")
            if "installed" in status and "not-installed" not in status:
                out.append((fields["Package"], fields["Version"]))
    return out


def parse_apk_installed(text: str) -> list[tuple[str, str]]:
    out = []
    for block in text.split("\n\n"):
        name = version = None
        for line in block.splitlines():
            if line.startswith("P:"):
                name = line[2:].strip()
            elif line.startswith("V:"):
                version = line[2:].strip()
        if name and version:
            out.append((name, version))
    return out


def parse_python_metadata(text: str) -> tuple[str, str] | None:
    name = version = None
    for line in text.splitlines():
        if not line.strip():
            break  # headers end at first blank line
        if line.startswith("Name:"):
            name = line[5:].strip()
        elif line.startswith("Version:"):
            version = line[8:].strip()
    return (name, version) if name and version else None


def parse_npm_package(text: str) -> tuple[str, str] | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(data, dict) and data.get("name") and data.get("version"):
        return str(data["name"]), str(data["version"])
    return None


def detect_distro(image: ImageArchive) -> str:
    raw = image.read_final("etc/os-release") or image.read_final("usr/lib/os-release")
    if not raw:
        return ""
    for line in raw.decode("utf-8", "ignore").splitlines():
        if line.startswith("ID="):
            return line[3:].strip().strip('"')
    return ""


def extract_components(image: ImageArchive) -> list[Component]:
    distro = detect_distro(image)
    comps: dict[tuple[str, str, str], Component] = {}

    def want(path: str) -> bool:
        return (
            path == "var/lib/dpkg/status"
            or path.startswith("var/lib/dpkg/status.d/")
            or path == "lib/apk/db/installed"
            or bool(PY_META.search(path))
            or bool(NPM_PKG.search(path))
        )

    for lf, data in image.iter_final(want):
        text = data.decode("utf-8", "ignore")
        path = lf.path
        found: list[tuple[str, str, str]] = []
        if path.startswith("var/lib/dpkg/status"):
            found = [(n, v, "deb") for n, v in parse_dpkg_status(text)]
        elif path == "lib/apk/db/installed":
            found = [(n, v, "apk") for n, v in parse_apk_installed(text)]
        elif PY_META.search(path):
            nv = parse_python_metadata(text)
            found = [(nv[0], nv[1], "pypi")] if nv else []
        elif NPM_PKG.search(path):
            nv = parse_npm_package(text)
            found = [(nv[0], nv[1], "npm")] if nv else []
        for name, version, eco in found:
            comps[(eco, name, version)] = Component(name, version, eco, path,
                                                     distro if eco in ("deb", "apk") else "")
    return sorted(comps.values(), key=lambda c: (c.ecosystem, c.name.lower(), c.version))


def to_cyclonedx(image: ImageArchive, components: list[Component]) -> dict[str, Any]:
    tag = image.repo_tags[0] if image.repo_tags else image.config_digest
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": [{"vendor": "UTK", "name": "mdcsec", "version": "0.2.0"}],
            "component": {"type": "container", "name": tag, "version": image.config_digest},
        },
        "components": [
            {
                "type": "library" if c.ecosystem in ("pypi", "npm") else "application",
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "properties": [{"name": "mdcsec:source_path", "value": c.source_path}],
            }
            for c in components
        ],
    }
