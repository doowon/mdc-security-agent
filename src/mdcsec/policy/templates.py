"""AI-container policy templates (report Table 7) rendered for Kubernetes.

Three policy layers per container profile (``mdcsec.io/profile`` pod label):

=============  ===============================  ============================  =============================
layer          training                         inference                     preprocess
=============  ===============================  ============================  =============================
Admission      gate-approved image, no          + read-only root filesystem   + source-data volumes mounted
               privileged, drop ALL caps,                                     read-only
               hostPath only for accelerators
Runtime        seccomp profile, allocated       process allow-list (drift)    no download-and-execute
               accelerator devices only
Network        data/model stores only           ingress via gateway only      data store only, no egress
=============  ===============================  ============================  =============================

Admission rules are emitted both as Kyverno ClusterPolicies and as
Gatekeeper ConstraintTemplates/Constraints, so either engine can be used.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

import yaml

from .seccomp import profile_for

PROFILES = ("training", "inference", "preprocess")
PROFILE_LABEL = "mdcsec.io/profile"
ROLE_LABEL = "mdcsec.io/role"
QUARANTINE_LABEL = "mdcsec.io/quarantine"
GATE_ANNOTATION = "mdcsec.io/gate-decision"
DIGEST_ANNOTATION = "mdcsec.io/config-digest"
DEFAULT_DEVICE_PATHS = ("/dev/nvidia", "/dev/dri", "/dev/npu", "/dev/infiniband")


def _dump(docs: Iterable[Mapping[str, Any]]) -> bytes:
    return yaml.safe_dump_all(list(docs), sort_keys=False, default_flow_style=False).encode()


def _match(profiles: Iterable[str]) -> dict[str, Any]:
    return {"any": [{"resources": {
        "kinds": ["Pod"],
        "selector": {"matchExpressions": [{"key": PROFILE_LABEL, "operator": "In", "values": list(profiles)}]},
    }}]}


def _cluster_policy(name: str, title: str, description: str, rules: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {
            "name": name,
            "annotations": {
                "policies.kyverno.io/title": title,
                "policies.kyverno.io/category": "mdcsec AI container security",
                "policies.kyverno.io/severity": "high",
                "policies.kyverno.io/description": description,
            },
        },
        "spec": {"validationFailureAction": "Enforce", "background": True, "rules": rules},
    }


def kyverno_policies(device_paths: Iterable[str] = DEFAULT_DEVICE_PATHS,
                     cosign_public_key: str | None = None, registry_pattern: str = "*") -> list[dict[str, Any]]:
    allp = list(PROFILES)
    device_globs = [p.rstrip("/") + "*" for p in device_paths]
    docs = [
        _cluster_policy(
            "mdcsec-require-gate-approval", "Require mdcsec gate approval",
            "Pods must carry the allow decision and config digest written by the mdcsec gate/admission step.",
            [{"name": "gate-annotations", "match": _match(allp), "validate": {
                "message": "image has not passed the mdcsec pre-check / migration gate",
                "pattern": {"metadata": {"annotations": {GATE_ANNOTATION: "allow", DIGEST_ANNOTATION: "sha256:*"}}},
            }}]),
        _cluster_policy(
            "mdcsec-disallow-privileged", "Disallow privileged AI containers",
            "Privileged mode removes container isolation; accelerators are exposed via device plugins instead.",
            [{"name": "no-privileged", "match": _match(allp), "validate": {
                "message": "privileged containers are not allowed for AI workloads",
                "pattern": {"spec": {
                    "=(initContainers)": [{"=(securityContext)": {"=(privileged)": "false"}}],
                    "containers": [{"=(securityContext)": {"=(privileged)": "false"}}],
                }},
            }}]),
        _cluster_policy(
            "mdcsec-drop-all-capabilities", "Require dropping all capabilities",
            "Every container must drop ALL Linux capabilities.",
            [{"name": "drop-all", "match": _match(allp), "validate": {
                "message": "containers must drop ALL capabilities",
                "foreach": [{"list": "request.object.spec.containers[]", "deny": {"conditions": {"all": [{
                    "key": "ALL", "operator": "AnyNotIn",
                    "value": "{{ element.securityContext.capabilities.drop[].to_upper(@) || `[]` }}",
                }]}}}],
            }}]),
        _cluster_policy(
            "mdcsec-restrict-hostpath", "Restrict hostPath to accelerator devices",
            "hostPath volumes are only allowed for accelerator device nodes.",
            [{"name": "device-paths-only", "match": _match(allp), "validate": {
                "message": "hostPath volumes are limited to accelerator device paths",
                "foreach": [{"list": "request.object.spec.volumes[?hostPath]", "deny": {"conditions": {"all": [{
                    "key": "{{ element.hostPath.path }}", "operator": "AnyNotIn", "value": device_globs,
                }]}}}],
            }}]),
        _cluster_policy(
            "mdcsec-require-seccomp", "Require a seccomp profile",
            "Pods must run with RuntimeDefault or an mdcsec Localhost seccomp profile.",
            [{"name": "seccomp", "match": _match(allp), "validate": {
                "message": "set spec.securityContext.seccompProfile.type to RuntimeDefault or Localhost",
                "pattern": {"spec": {"securityContext": {"seccompProfile": {"type": "RuntimeDefault | Localhost"}}}},
            }}]),
        _cluster_policy(
            "mdcsec-inference-readonly-rootfs", "Inference containers use a read-only root filesystem",
            "Inference containers must not modify their image at run time (drift prevention).",
            [{"name": "readonly-rootfs", "match": _match(["inference"]), "validate": {
                "message": "inference containers must set readOnlyRootFilesystem: true",
                "pattern": {"spec": {"containers": [{"securityContext": {"readOnlyRootFilesystem": True}}]}},
            }}]),
        _cluster_policy(
            "mdcsec-preprocess-readonly-source", "Preprocessing mounts source data read-only",
            "Volumes named source-data* must be mounted read-only in preprocessing pods.",
            [{"name": "readonly-source-data", "match": _match(["preprocess"]), "validate": {
                "message": "source-data volumes must be mounted readOnly",
                "foreach": [{"list": "request.object.spec.containers[].volumeMounts[]", "deny": {"conditions": {"all": [
                    {"key": "{{ starts_with(element.name, 'source-data') }}", "operator": "Equals", "value": True},
                    {"key": "{{ element.readOnly || `false` }}", "operator": "Equals", "value": False},
                ]}}}],
            }}]),
    ]
    if cosign_public_key:
        docs.append(_cluster_policy(
            "mdcsec-verify-image-signature", "Verify image signatures",
            "Images must be signed with the MDC project cosign key.",
            [{"name": "cosign", "match": _match(allp), "verifyImages": [{
                "imageReferences": [registry_pattern],
                "attestors": [{"entries": [{"keys": {"publicKeys": cosign_public_key.strip()}}]}],
            }]}]))
    return docs


HOSTPATH_REGO = """package mdcsechostpathallowlist

violation[{"msg": msg}] {
  volume := input.review.object.spec.volumes[_]
  path := volume.hostPath.path
  not allowed(path)
  msg := sprintf("hostPath %v is not an allowed accelerator device path", [path])
}

allowed(path) {
  prefix := input.parameters.allowedPrefixes[_]
  startswith(path, prefix)
}
"""

PRIVILEGED_REGO = """package mdcsecprivileged

violation[{"msg": msg}] {
  c := input_containers[_]
  c.securityContext.privileged
  msg := sprintf("privileged container %v is not allowed", [c.name])
}

violation[{"msg": msg}] {
  c := input_containers[_]
  not drops_all(c)
  msg := sprintf("container %v must drop ALL capabilities", [c.name])
}

drops_all(c) {
  upper(c.securityContext.capabilities.drop[_]) == "ALL"
}

input_containers[c] {
  c := input.review.object.spec.containers[_]
}

input_containers[c] {
  c := input.review.object.spec.initContainers[_]
}
"""


def gatekeeper_policies(device_paths: Iterable[str] = DEFAULT_DEVICE_PATHS) -> list[dict[str, Any]]:
    selector = {"matchExpressions": [{"key": PROFILE_LABEL, "operator": "In", "values": list(PROFILES)}]}
    match = {"kinds": [{"apiGroups": [""], "kinds": ["Pod"]}], "labelSelector": selector}
    return [
        {
            "apiVersion": "templates.gatekeeper.sh/v1",
            "kind": "ConstraintTemplate",
            "metadata": {"name": "mdcsechostpathallowlist"},
            "spec": {
                "crd": {"spec": {"names": {"kind": "MdcsecHostPathAllowlist"}, "validation": {"openAPIV3Schema": {
                    "type": "object",
                    "properties": {"allowedPrefixes": {"type": "array", "items": {"type": "string"}}}}}}},
                "targets": [{"target": "admission.k8s.gatekeeper.sh", "rego": HOSTPATH_REGO}],
            },
        },
        {
            "apiVersion": "templates.gatekeeper.sh/v1",
            "kind": "ConstraintTemplate",
            "metadata": {"name": "mdcsecprivileged"},
            "spec": {
                "crd": {"spec": {"names": {"kind": "MdcsecPrivileged"}}},
                "targets": [{"target": "admission.k8s.gatekeeper.sh", "rego": PRIVILEGED_REGO}],
            },
        },
        {
            "apiVersion": "constraints.gatekeeper.sh/v1beta1",
            "kind": "MdcsecHostPathAllowlist",
            "metadata": {"name": "mdcsec-hostpath-accelerators-only"},
            "spec": {"enforcementAction": "deny", "match": match,
                     "parameters": {"allowedPrefixes": list(device_paths)}},
        },
        {
            "apiVersion": "constraints.gatekeeper.sh/v1beta1",
            "kind": "MdcsecPrivileged",
            "metadata": {"name": "mdcsec-no-privileged"},
            "spec": {"enforcementAction": "deny", "match": match},
        },
    ]


def _np(name: str, namespace: str, pod_selector: dict[str, Any], types: list[str],
        ingress: list[dict[str, Any]] | None = None, egress: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {"podSelector": pod_selector, "policyTypes": types}
    if ingress is not None:
        spec["ingress"] = ingress
    if egress is not None:
        spec["egress"] = egress
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": namespace, "labels": {"app.kubernetes.io/managed-by": "mdcsec"}},
            "spec": spec}


def _peer(roles: list[str]) -> dict[str, Any]:
    return {"namespaceSelector": {}, "podSelector": {"matchExpressions": [
        {"key": ROLE_LABEL, "operator": "In", "values": roles}]}}


def network_policies(namespace: str) -> list[dict[str, Any]]:
    dns = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                   "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
           "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}
    prof = lambda p: {"matchLabels": {PROFILE_LABEL: p}}  # noqa: E731
    return [
        _np("mdcsec-default-deny", namespace, {}, ["Ingress", "Egress"], [], []),
        _np("mdcsec-allow-dns", namespace, {}, ["Egress"], None, [dns]),
        _np("mdcsec-training-egress", namespace, prof("training"), ["Egress"], None,
            [{"to": [_peer(["datastore", "model-registry"])]}]),
        _np("mdcsec-training-collectives", namespace, prof("training"), ["Ingress", "Egress"],
            [{"from": [{"podSelector": prof("training")}]}], [{"to": [{"podSelector": prof("training")}]}]),
        _np("mdcsec-inference-ingress", namespace, prof("inference"), ["Ingress"],
            [{"from": [_peer(["gateway"])]}], None),
        _np("mdcsec-inference-egress", namespace, prof("inference"), ["Egress"], None,
            [{"to": [_peer(["model-registry"])]}]),
        _np("mdcsec-preprocess-egress", namespace, prof("preprocess"), ["Egress"], None,
            [{"to": [_peer(["datastore"])]}]),
        _np("mdcsec-quarantine", namespace, {"matchLabels": {QUARANTINE_LABEL: "true"}}, ["Ingress", "Egress"], [], []),
    ]


def render_all(namespaces: Iterable[str] = ("ai-workloads",), device_paths: Iterable[str] = DEFAULT_DEVICE_PATHS,
               cosign_public_key: str | None = None, registry_pattern: str = "*") -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for doc in kyverno_policies(device_paths, cosign_public_key, registry_pattern):
        files[f"kyverno/{doc['metadata']['name']}.yaml"] = _dump([doc])
    files["gatekeeper/mdcsec-gatekeeper.yaml"] = _dump(gatekeeper_policies(device_paths))
    for ns in namespaces:
        files[f"networkpolicy/{ns}.yaml"] = _dump(network_policies(ns))
    for p in PROFILES:
        files[f"seccomp/mdcsec/{p}.json"] = (json.dumps(profile_for(p), indent=2) + "\n").encode()
    return files
