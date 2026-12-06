"""Container-attack taxonomy tagger.

The taxonomy follows Zeng et al., "Full-stack vulnerability analysis of the
cloud-native platform" (Computers & Security, 2023), which groups Docker CVEs
into two attack types and seven impacts:

* privilege escalation: file-system tampering/access, escalation in container,
  security-mechanism bypass, information leakage, code execution
* denial of service: disability, resource exhaustion

Classification uses the CWE identifiers first and description keywords as a
fallback.  A separate ``container_escape`` flag marks CVEs that let a
workload reach the host -- the highest-priority class inside an MDC.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

ATTACK_TYPES = ("privilege_escalation", "denial_of_service")
IMPACTS = (
    "file_system_tampering",
    "escalation_in_container",
    "security_mechanism_bypass",
    "information_leakage",
    "code_execution",
    "disability",
    "resource_exhaustion",
)
DOS_IMPACTS = {"disability", "resource_exhaustion"}

CWE_IMPACT: dict[str, str] = {
    # file system tampering / access
    "CWE-22": "file_system_tampering", "CWE-23": "file_system_tampering", "CWE-59": "file_system_tampering",
    "CWE-61": "file_system_tampering", "CWE-367": "file_system_tampering", "CWE-276": "file_system_tampering",
    "CWE-281": "file_system_tampering", "CWE-552": "file_system_tampering", "CWE-732": "file_system_tampering",
    # escalation inside the container
    "CWE-250": "escalation_in_container", "CWE-266": "escalation_in_container",
    "CWE-269": "escalation_in_container", "CWE-271": "escalation_in_container",
    "CWE-648": "escalation_in_container",
    # security mechanism bypass
    "CWE-284": "security_mechanism_bypass", "CWE-285": "security_mechanism_bypass",
    "CWE-287": "security_mechanism_bypass", "CWE-693": "security_mechanism_bypass",
    "CWE-862": "security_mechanism_bypass", "CWE-863": "security_mechanism_bypass",
    "CWE-1188": "security_mechanism_bypass",
    # information leakage
    "CWE-200": "information_leakage", "CWE-209": "information_leakage", "CWE-212": "information_leakage",
    "CWE-312": "information_leakage", "CWE-319": "information_leakage", "CWE-359": "information_leakage",
    "CWE-522": "information_leakage", "CWE-532": "information_leakage", "CWE-538": "information_leakage",
    # code execution
    "CWE-77": "code_execution", "CWE-78": "code_execution", "CWE-94": "code_execution",
    "CWE-416": "code_execution", "CWE-434": "code_execution", "CWE-502": "code_execution",
    "CWE-787": "code_execution", "CWE-88": "code_execution",
    # denial of service
    "CWE-400": "resource_exhaustion", "CWE-401": "resource_exhaustion", "CWE-407": "resource_exhaustion",
    "CWE-674": "resource_exhaustion", "CWE-770": "resource_exhaustion", "CWE-789": "resource_exhaustion",
    "CWE-476": "disability", "CWE-617": "disability", "CWE-835": "disability", "CWE-404": "disability",
    "CWE-754": "disability",
}

KEYWORD_IMPACT: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(memory|cpu|disk|resource)\s+(exhaustion|consumption)|consume all|unbounded|oom\b", re.I),
     "resource_exhaustion"),
    (re.compile(r"denial of service|crash|panic|hang|infinite loop|null pointer", re.I), "disability"),
    (re.compile(r"execute arbitrary (code|commands)|remote code execution|command injection", re.I),
     "code_execution"),
    (re.compile(r"(leak|disclos|expos)\w*.{0,40}(credential|password|secret|token|environment|information)",
                re.I), "information_leakage"),
    (re.compile(r"(bypass|circumvent)\w*.{0,40}(apparmor|selinux|seccomp|restriction|policy|authoriz)", re.I),
     "security_mechanism_bypass"),
    (re.compile(r"(symlink|symbolic link|path traversal|directory traversal|overwrite|tamper)\w*", re.I),
     "file_system_tampering"),
    (re.compile(r"(gain|obtain|escalat)\w*.{0,30}(root|privilege)", re.I), "escalation_in_container"),
]

ESCAPE_PATTERNS = re.compile(
    r"container (escape|breakout)|escape (from )?the container|break(ing)? out of (the )?container"
    r"|(access|write|overwrite)\w*.{0,40}host('s)? (file ?system|binary|runc)"
    r"|/proc/self/exe|host (root|filesystem) access|outside (of )?the container",
    re.I,
)

COMPONENTS: dict[str, re.Pattern[str]] = {
    "runc": re.compile(r"\brunc\b", re.I),
    "containerd": re.compile(r"\bcontainerd\b", re.I),
    "docker": re.compile(r"\b(docker(d|-ce|\.io)?|moby)\b", re.I),
    "buildkit": re.compile(r"\bbuildkit\b", re.I),
    "cri-o": re.compile(r"\bcri-o\b", re.I),
    "podman": re.compile(r"\bpodman\b", re.I),
    "kubernetes": re.compile(r"\b(kubernetes|kubelet|kube-apiserver|kubectl)\b", re.I),
    "nvidia-container-toolkit": re.compile(r"nvidia container (toolkit|runtime)|libnvidia-container", re.I),
    "istio": re.compile(r"\bistio\b", re.I),
    "helm": re.compile(r"\bhelm\b", re.I),
}

PACKAGE_ALIASES: dict[str, tuple[str, ...]] = {
    "docker": ("docker", "docker.io", "docker-ce", "moby-engine"),
    "containerd": ("containerd", "containerd.io"),
    "runc": ("runc",),
    "kubernetes": ("kubernetes", "kubelet", "kubectl", "kubeadm"),
    "buildkit": ("buildkit",),
    "nvidia_container_toolkit": ("nvidia-container-toolkit", "libnvidia-container1"),
}


@dataclass
class TagResult:
    attack_type: str | None
    impact: str | None
    container_escape: bool
    components: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


class Tagger:
    def tag(self, description: str, cwes: Iterable[str] = (), products: Iterable[str] = ()) -> TagResult:
        evidence: list[str] = []
        impact = None
        for cwe in cwes:
            if cwe in CWE_IMPACT:
                impact = CWE_IMPACT[cwe]
                evidence.append(f"cwe:{cwe}")
                break
        if impact is None:
            for pattern, imp in KEYWORD_IMPACT:
                if pattern.search(description):
                    impact = imp
                    evidence.append(f"keyword:{pattern.pattern[:30]}")
                    break
        text = description + " " + " ".join(products)
        components = sorted(name for name, rx in COMPONENTS.items() if rx.search(text))
        escape = bool(ESCAPE_PATTERNS.search(description))
        if escape:
            evidence.append("escape-keyword")
            if impact is None:
                impact = "file_system_tampering"
        attack = None
        if impact:
            attack = "denial_of_service" if impact in DOS_IMPACTS else "privilege_escalation"
        return TagResult(attack, impact, escape, components, evidence)
