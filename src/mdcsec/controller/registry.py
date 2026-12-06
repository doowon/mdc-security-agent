"""Minimal OCI Distribution (registry v2) client.

Supports anonymous, basic and bearer-token (``WWW-Authenticate: Bearer``)
authentication, tag listing with pagination, manifest/index resolution for a
platform, and blob download with digest verification into an OCI image
layout directory that :class:`mdcsec.scanner.image.ImageArchive` can open.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import httpx

ACCEPT_MANIFESTS = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
_CHALLENGE = re.compile(r'(\w+)="([^"]*)"')


class RegistryError(RuntimeError):
    pass


class RegistryClient:
    def __init__(self, base_url: str, username: str | None = None, password: str | None = None,
                 client: httpx.Client | None = None, verify: bool | str = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth = (username, password) if username else None
        self._http = client or httpx.Client(timeout=120.0, verify=verify, follow_redirects=True)
        self._tokens: dict[str, str] = {}

    # -- auth ---------------------------------------------------------------
    def _token(self, challenge: str, scope_default: str) -> str:
        params = dict(_CHALLENGE.findall(challenge))
        realm = params.pop("realm", None)
        if not realm:
            raise RegistryError(f"bearer challenge without realm: {challenge}")
        params.setdefault("scope", scope_default)
        resp = self._http.get(realm, params=params, auth=self.auth)
        if resp.status_code != 200:
            raise RegistryError(f"token endpoint returned {resp.status_code}")
        data = resp.json()
        token = data.get("token") or data.get("access_token")
        if not token:
            raise RegistryError("token endpoint returned no token")
        return token

    def _get(self, path: str, repo: str, headers: dict[str, str] | None = None, stream: bool = False) -> httpx.Response:
        url = f"{self.base_url}{path}"
        headers = dict(headers or {})
        scope = f"repository:{repo}:pull" if repo else ""
        for _ in range(2):
            if repo in self._tokens:
                headers["Authorization"] = f"Bearer {self._tokens[repo]}"
            req = self._http.build_request("GET", url, headers=headers)
            resp = self._http.send(req, stream=stream, auth=self.auth if "Authorization" not in headers else None)
            if resp.status_code == 401:
                challenge = resp.headers.get("www-authenticate", "")
                resp.close()
                if challenge.lower().startswith("bearer"):
                    self._tokens[repo] = self._token(challenge[len("bearer"):].strip(), scope)
                    continue
                raise RegistryError(f"unauthorized for {repo}")
            return resp
        raise RegistryError(f"authentication failed for {repo}")

    # -- API ----------------------------------------------------------------
    def list_tags(self, repo: str, page_size: int = 200) -> list[str]:
        tags: list[str] = []
        path = f"/v2/{repo}/tags/list?n={page_size}"
        while path:
            resp = self._get(path, repo)
            if resp.status_code == 404:
                return []
            resp.raise_for_status()
            tags += resp.json().get("tags") or []
            link = resp.headers.get("link", "")
            m = re.search(r"<([^>]+)>;\s*rel=\"?next\"?", link)
            path = m.group(1) if m else ""
            if path.startswith("http"):
                path = path[len(self.base_url):]
        return tags

    def manifest(self, repo: str, reference: str) -> tuple[dict[str, Any], str, bytes]:
        resp = self._get(f"/v2/{repo}/manifests/{reference}", repo, {"Accept": ACCEPT_MANIFESTS})
        if resp.status_code != 200:
            raise RegistryError(f"manifest {repo}:{reference} -> {resp.status_code}")
        raw = resp.content
        digest = resp.headers.get("docker-content-digest") or "sha256:" + hashlib.sha256(raw).hexdigest()
        return json.loads(raw), digest, raw

    def resolve(self, repo: str, reference: str, platform: str = "linux/amd64") -> tuple[dict[str, Any], str, bytes]:
        manifest, digest, raw = self.manifest(repo, reference)
        media = manifest.get("mediaType", "")
        if media in INDEX_TYPES or "manifests" in manifest:
            os_name, _, arch = platform.partition("/")
            chosen = next((m for m in manifest["manifests"]
                           if (m.get("platform") or {}).get("os") == os_name
                           and (m.get("platform") or {}).get("architecture") == arch), None)
            if chosen is None:
                raise RegistryError(f"{repo}:{reference} has no {platform} image")
            return self.manifest(repo, chosen["digest"])
        return manifest, digest, raw

    def blob(self, repo: str, digest: str, dest: Path) -> Path:
        algo, _, expected = digest.partition(":")
        if algo != "sha256":
            raise RegistryError(f"unsupported digest algorithm {algo}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        resp = self._get(f"/v2/{repo}/blobs/{digest}", repo, stream=True)
        try:
            if resp.status_code != 200:
                raise RegistryError(f"blob {digest} -> {resp.status_code}")
            with open(dest, "wb") as fh:
                for chunk in resp.iter_bytes(1 << 20):
                    h.update(chunk)
                    fh.write(chunk)
        finally:
            resp.close()
        if h.hexdigest() != expected:
            dest.unlink(missing_ok=True)
            raise RegistryError(f"digest mismatch for {digest}")
        return dest

    def pull_to_layout(self, repo: str, reference: str, layout_dir: str | Path,
                       platform: str = "linux/amd64") -> tuple[Path, str]:
        """Download an image into an OCI layout directory; returns (dir, manifest digest)."""
        root = Path(layout_dir)
        manifest, digest, raw = self.resolve(repo, reference, platform)
        blobs = root / "blobs" / "sha256"
        blobs.mkdir(parents=True, exist_ok=True)
        (blobs / digest.split(":", 1)[1]).write_bytes(raw)
        for desc in [manifest["config"], *manifest["layers"]]:
            target = blobs / desc["digest"].split(":", 1)[1]
            if not target.exists():
                self.blob(repo, desc["digest"], target)
        (root / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}))
        index = {"schemaVersion": 2, "manifests": [{
            "mediaType": manifest.get("mediaType", "application/vnd.oci.image.manifest.v1+json"),
            "digest": digest, "size": len(raw),
            "annotations": {"org.opencontainers.image.ref.name": f"{repo}:{reference}"},
            "platform": {"os": platform.split("/")[0], "architecture": platform.split("/")[1]},
        }]}
        (root / "index.json").write_text(json.dumps(index))
        return root, digest
