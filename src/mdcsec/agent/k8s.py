"""Minimal Kubernetes REST client (no kubernetes-client dependency).

Supports in-cluster service-account configuration, listing/watching objects,
patching labels, deleting pods and server-side apply of arbitrary manifests
(used to apply policy bundles).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import yaml

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
FIELD_MANAGER = "mdcsec"

PLURALS = {
    "NetworkPolicy": "networkpolicies",
    "ClusterPolicy": "clusterpolicies",
    "Policy": "policies",
    "ConstraintTemplate": "constrainttemplates",
    "Endpoints": "endpoints",
}
CLUSTER_SCOPED = {"ClusterPolicy", "ConstraintTemplate", "Namespace", "ClusterRole", "ClusterRoleBinding",
                  "CustomResourceDefinition"}


def plural_of(kind: str, api_version: str) -> str:
    if kind in PLURALS:
        return PLURALS[kind]
    if api_version.startswith("constraints.gatekeeper.sh/"):
        return kind.lower()  # Gatekeeper constraint CRDs use the lower-cased kind
    low = kind.lower()
    return low + ("es" if low.endswith("s") else "s")


class KubeClient:
    def __init__(self, base_url: str, token: str | None = None, ca: str | bool = True,
                 client: httpx.Client | None = None) -> None:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._http = client or httpx.Client(base_url=base_url, verify=ca, headers=headers, timeout=30.0)
        if client is not None:
            self._http.headers.update(headers)

    @classmethod
    def in_cluster(cls) -> KubeClient:
        host = os.environ.get("KUBERNETES_SERVICE_HOST")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        if not host:
            raise RuntimeError("not running inside a Kubernetes pod")
        token = (SA_DIR / "token").read_text().strip()
        return cls(f"https://{host}:{port}", token, str(SA_DIR / "ca.crt"))

    @staticmethod
    def _path(api_version: str, plural: str, namespace: str | None, name: str | None = None) -> str:
        base = f"/api/{api_version}" if "/" not in api_version else f"/apis/{api_version}"
        ns = f"/namespaces/{namespace}" if namespace else ""
        return f"{base}{ns}/{plural}" + (f"/{name}" if name else "")

    def get(self, api_version: str, plural: str, name: str, namespace: str | None = None) -> dict[str, Any]:
        r = self._http.get(self._path(api_version, plural, namespace, name))
        r.raise_for_status()
        return r.json()

    def list(self, api_version: str, plural: str, namespace: str | None = None,
             field_selector: str | None = None, label_selector: str | None = None) -> list[dict[str, Any]]:
        params = {k: v for k, v in {"fieldSelector": field_selector, "labelSelector": label_selector}.items() if v}
        r = self._http.get(self._path(api_version, plural, namespace), params=params)
        r.raise_for_status()
        return r.json().get("items", [])

    def watch(self, api_version: str, plural: str, namespace: str | None = None,
              field_selector: str | None = None, resource_version: str | None = None,
              timeout_s: int = 300) -> Iterator[dict[str, Any]]:
        params: dict[str, Any] = {"watch": "1", "timeoutSeconds": timeout_s, "allowWatchBookmarks": "true"}
        if field_selector:
            params["fieldSelector"] = field_selector
        if resource_version:
            params["resourceVersion"] = resource_version
        with self._http.stream("GET", self._path(api_version, plural, namespace), params=params,
                               timeout=httpx.Timeout(timeout_s + 30.0)) as r:
            r.raise_for_status()
            for line in r.iter_lines():
                if line:
                    yield json.loads(line)

    def pods_on_node(self, node: str) -> list[dict[str, Any]]:
        return self.list("v1", "pods", field_selector=f"spec.nodeName={node}")

    def patch_labels(self, namespace: str, pod: str, labels: dict[str, str | None]) -> dict[str, Any]:
        r = self._http.patch(self._path("v1", "pods", namespace, pod),
                             content=json.dumps({"metadata": {"labels": labels}}),
                             headers={"Content-Type": "application/merge-patch+json"})
        r.raise_for_status()
        return r.json()

    def delete_pod(self, namespace: str, pod: str, grace_s: int = 0) -> None:
        r = self._http.delete(self._path("v1", "pods", namespace, pod), params={"gracePeriodSeconds": grace_s})
        if r.status_code not in (200, 202, 404):
            r.raise_for_status()

    def apply(self, manifest: dict[str, Any]) -> dict[str, Any]:
        """Server-side apply one manifest."""
        api_version, kind = manifest["apiVersion"], manifest["kind"]
        meta = manifest.get("metadata") or {}
        ns = None if kind in CLUSTER_SCOPED else meta.get("namespace")
        path = self._path(api_version, plural_of(kind, api_version), ns, meta["name"])
        r = self._http.patch(path, params={"fieldManager": FIELD_MANAGER, "force": "true"},
                             content=yaml.safe_dump(manifest), headers={"Content-Type": "application/apply-patch+yaml"})
        r.raise_for_status()
        return r.json()
