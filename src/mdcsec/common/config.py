"""Configuration loading: YAML file + ``MDCSEC_*`` environment overrides.

Environment variables use double underscores for nesting, e.g.
``MDCSEC_MANAGER__URL=https://manager:8443`` sets ``manager.url``.
"""

from __future__ import annotations

import copy
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "resource": {"mdc_id": "mdc-local", "cluster_id": "cluster-0", "node_id": None},
    "agent": {
        "id": None,
        "controller_url": "https://mdcsec-controller.mdcsec-system:9443",
        "buffer_path": "/var/lib/mdcsec/agent-outbox.db",
        "heartbeat_interval_s": 30,
        "collectors": ["procfs", "k8s_events"],
        "paths": {"proc": "/proc", "tetragon": "/var/run/cilium/tetragon/tetragon.log",
                  "falco": "/var/run/falco/events.json", "audit": "/var/log/kubernetes/audit/audit.log"},
        "dry_run": True,
        "learning": False,
        "accelerator_device_globs": ["/dev/nvidia*", "/dev/dri/*", "/dev/npu*"],
        "egress_allow_cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    },
    "controller": {
        "listen": "0.0.0.0:9443",
        "buffer_path": "/var/lib/mdcsec/outbox.db",
        "batch_size": 200,
        "periodic_scan_interval_s": 21600,
        "registry": {"url": None, "repositories": [], "username": None, "password": None},
        "policy_poll_interval_s": 300,
        "policy_dir": "/var/lib/mdcsec/policy",
        "policy_public_key": None,
    },
    "manager": {
        "url": "https://mdcsec-manager:8443",
        "db_path": "/var/lib/mdcsec/manager.db",
        "stale_after_s": 120,
        "down_after_s": 600,
        "sink": {"type": "ndjson", "path": "/var/log/mdcsec/events.ndjson"},
        "gate_trust_dir": None,
        "policy_public_key": None,
        "agent_tokens_file": None,
        "admin_token_sha256": None,
    },
    "tls": {"ca": None, "cert": None, "key": None, "token": None},
    "gate": {
        "require_signature": False,
        "block_on_secrets": True,
        "block_severities": ["critical"],
        "quarantine_high_threshold": 5,
        "base_layers": 0,
    },
    "dataset": {"db_path": "/var/lib/mdcsec/vulndb.sqlite", "nvd_api_key": None},
}


def deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(dict(base))
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(out.get(key), Mapping):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _coerce(value: str) -> Any:
    low = value.lower()
    if low in {"true", "yes", "on"}:
        return True
    if low in {"false", "no", "off"}:
        return False
    if low in {"null", "none", ""}:
        return None
    for cast in (int, float):
        try:
            return cast(value)
        except ValueError:
            pass
    if "," in value:
        return [v.strip() for v in value.split(",") if v.strip()]
    return value


def env_overrides(environ: Mapping[str, str] | None = None, prefix: str = "MDCSEC_") -> dict[str, Any]:
    environ = os.environ if environ is None else environ
    out: dict[str, Any] = {}
    for key, value in environ.items():
        if not key.startswith(prefix):
            continue
        path = key[len(prefix):].lower().split("__")
        node = out
        for part in path[:-1]:
            node = node.setdefault(part, {})
        node[path[-1]] = _coerce(value)
    return out


def load_config(path: str | os.PathLike[str] | None = None,
                environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        data = yaml.safe_load(Path(path).read_text()) or {}
        if not isinstance(data, Mapping):
            raise ValueError(f"{path}: top level must be a mapping")
        cfg = deep_merge(cfg, data)
    cfg = deep_merge(cfg, env_overrides(environ))
    if not cfg["agent"].get("id"):
        node = cfg["resource"].get("node_id") or os.uname().nodename
        cfg["agent"]["id"] = f"{cfg['resource']['mdc_id']}.{cfg['resource']['cluster_id']}.{node}"
    return cfg
