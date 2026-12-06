"""HTTP client for the Security Manager (also used by node agents to reach their controller)."""

from __future__ import annotations

import gzip
import json
from typing import Any

import httpx


class UpstreamError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, retryable: bool = True) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable


class ManagerClient:
    def __init__(self, base_url: str, *, ca: str | None = None, cert: str | None = None, key: str | None = None,
                 token: str | None = None, timeout: float = 15.0, client: httpx.Client | None = None) -> None:
        headers = {"User-Agent": "mdcsec/0.2"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if client is None:
            verify: Any = ca if ca else True
            client = httpx.Client(base_url=base_url, verify=verify, cert=(cert, key) if cert and key else None,
                                  timeout=timeout, headers=headers)
        else:
            client.headers.update(headers)
        self._http = client

    def close(self) -> None:
        self._http.close()

    def _check(self, resp: httpx.Response) -> dict[str, Any]:
        if resp.status_code >= 500 or resp.status_code in (408, 429):
            raise UpstreamError(f"{resp.status_code}: {resp.text[:200]}", resp.status_code, True)
        if resp.status_code >= 400:
            raise UpstreamError(f"{resp.status_code}: {resp.text[:500]}", resp.status_code, False)
        return resp.json() if resp.content else {}

    def _request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        try:
            resp = self._http.request(method, url, **kwargs)
        except httpx.TransportError as exc:
            raise UpstreamError(f"transport error: {exc}") from exc
        return self._check(resp)

    def post_batch(self, agent_id: str, events: list[dict[str, Any]], compress: bool = True) -> dict[str, Any]:
        body = json.dumps({"agent_id": agent_id, "events": events}, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json"}
        if compress:
            body = gzip.compress(body, compresslevel=5)
            headers["Content-Encoding"] = "gzip"
        return self._request("POST", "/v1/events:batch", content=body, headers=headers)

    def heartbeat(self, hb: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/v1/agents/{hb['agent_id']}/heartbeat", json=hb)

    def get_policy(self, version: str = "latest") -> dict[str, Any] | None:
        try:
            return self._request("GET", f"/v1/policies/{version}")
        except UpstreamError as exc:
            if exc.status == 404:
                return None
            raise

    def post_verification(self, envelope: dict[str, Any], reporter_mdc: str, admitted: bool | None,
                          problems: list[str]) -> dict[str, Any]:
        return self._request("POST", "/v1/verifications", json={
            "envelope": envelope, "reporter_mdc": reporter_mdc, "admitted": admitted, "problems": problems})

    def agent_status(self, agent_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/agents/{agent_id}/status")
