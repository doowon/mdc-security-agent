"""Credential detection rules (report Table 4).

Each rule combines a regular expression with optional path filters, keyword
pre-filters (cheap substring checks before the regex runs) and a minimum
Shannon entropy for the captured secret, which removes most placeholders
such as ``password=changeme``.  Rules can be extended from YAML
(``load_rules``) using the same fields.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

PLACEHOLDER_HINTS = (
    "example", "changeme", "change_me", "placeholder", "dummy", "sample", "xxxxx", "<", ">",
    "${", "{{", "your_", "your-", "redacted", "****", "notasecret", "test1234", "password123",
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if any(h in low for h in PLACEHOLDER_HINTS):
        return True
    return len(set(value)) <= 2


@dataclass
class Rule:
    id: str
    description: str
    pattern: str
    severity: str = "high"
    kind: str = "credential"
    keywords: tuple[str, ...] = ()
    secret_group: int | str = 0
    min_entropy: float = 0.0
    path_pattern: str | None = None  # only scan matching paths
    path_only: bool = False  # the path alone is the finding (e.g. id_rsa present)
    skip_placeholders: bool = True
    _re: re.Pattern[str] = field(init=False, repr=False)
    _path_re: re.Pattern[str] | None = field(init=False, repr=False, default=None)

    def __post_init__(self) -> None:
        self._re = re.compile(self.pattern)
        self._path_re = re.compile(self.path_pattern) if self.path_pattern else None
        self.keywords = tuple(k.lower() for k in self.keywords)

    def applies_to(self, path: str) -> bool:
        return self._path_re is None or bool(self._path_re.search(path))

    def find(self, text: str) -> Iterable[tuple[int, int, str]]:
        """Yield (start, end, secret) for every match in *text*."""
        if self.keywords:
            low = text.lower()
            if not any(k in low for k in self.keywords):
                return
        for m in self._re.finditer(text):
            try:
                secret = m.group(self.secret_group) or m.group(0)
            except IndexError:
                secret = m.group(0)
            if self.skip_placeholders and looks_like_placeholder(secret):
                continue
            if self.min_entropy and shannon_entropy(secret) < self.min_entropy:
                continue
            yield m.start(), m.end(), secret


BUILTIN_RULES: list[Rule] = [
    Rule("private-key", "PEM-encoded private key (SSH/TLS/PGP)",
         r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
         severity="critical", keywords=("private key",), skip_placeholders=False),
    Rule("aws-access-key-id", "AWS access key ID",
         r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16})\b",
         severity="critical", secret_group=1, keywords=("akia", "asia", "agpa", "aida", "aroa", "anpa", "anva", "aipa")),
    Rule("aws-secret-access-key", "AWS secret access key assignment",
         r"(?i)aws_?secret_?access_?key\s*[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])",
         severity="critical", secret_group=1, keywords=("secret",), min_entropy=3.5),
    Rule("github-token", "GitHub token",
         r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
         severity="critical", secret_group=1, keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
    Rule("gitlab-token", "GitLab personal access token",
         r"\b(glpat-[0-9A-Za-z_\-]{20,})\b", severity="critical", secret_group=1, keywords=("glpat-",)),
    Rule("huggingface-token", "Hugging Face access token (model/dataset hubs)",
         r"\b(hf_[A-Za-z0-9]{34,})\b", severity="critical", secret_group=1, keywords=("hf_",), min_entropy=3.5),
    Rule("openai-key", "OpenAI-style API key",
         r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,})\b", severity="critical", secret_group=1,
         keywords=("sk-",), min_entropy=4.0),
    Rule("slack-token", "Slack token",
         r"\b(xox[abprs]-[0-9A-Za-z\-]{10,72})\b", severity="high", secret_group=1, keywords=("xox",)),
    Rule("google-api-key", "Google API key",
         r"\b(AIza[0-9A-Za-z_\-]{35})\b", severity="high", secret_group=1, keywords=("aiza",)),
    Rule("stripe-key", "Stripe live secret key",
         r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b", severity="critical", secret_group=1, keywords=("_live_",)),
    Rule("jwt", "JSON Web Token",
         r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b",
         severity="medium", secret_group=1, keywords=("eyj",)),
    Rule("docker-registry-auth", "Registry credentials in a Docker config.json",
         r"\"auth\"\s*:\s*\"([A-Za-z0-9+/=]{12,})\"", severity="critical", secret_group=1,
         path_pattern=r"(^|/)\.docker/config\.json$|(^|/)config\.json$", keywords=("auth",)),
    Rule("kubeconfig-credential", "Kubernetes client credential in kubeconfig",
         r"(?m)^\s*(?:client-key-data|token|password)\s*:\s*\"?([A-Za-z0-9+/=._\-]{20,})\"?\s*$",
         severity="critical", secret_group=1, path_pattern=r"(^|/)(\.kube/config|kubeconfig[^/]*|.*\.kubeconfig)$",
         min_entropy=3.0),
    Rule("db-connection-string", "Database/queue URL with embedded password",
         r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^:\s/@]+:([^@\s/]{4,})@",
         severity="high", secret_group=1, keywords=("://",)),
    Rule("generic-secret-assignment", "Secret-looking key/value assignment",
         r"(?i)\b(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|auth[_\-]?token|client[_\-]?secret)"
         r"\s*[\"']?\s*[:=]\s*[\"']?([^\s\"'#;,]{8,})",
         severity="medium", secret_group=1, min_entropy=3.2,
         keywords=("pass", "pwd", "secret", "key", "token")),
    Rule("ssh-private-key-file", "SSH private key file present",
         r"^", severity="high", kind="sensitive-file", path_only=True, skip_placeholders=False,
         path_pattern=r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$"),
    Rule("dotenv-file", "Environment file shipped in the image",
         r"^", severity="low", kind="sensitive-file", path_only=True, skip_placeholders=False,
         path_pattern=r"(^|/)\.env(\.[a-z]+)?$"),
]

SECRET_ENV_NAME = re.compile(
    r"(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|credential|auth)"
)


def load_rules(path: str | Path, include_builtin: bool = True) -> list[Rule]:
    """Load extra rules from YAML: a list of mappings with Rule fields."""
    data = yaml.safe_load(Path(path).read_text()) or []
    rules = list(BUILTIN_RULES) if include_builtin else []
    for item in data:
        item = dict(item)
        if "keywords" in item:
            item["keywords"] = tuple(item["keywords"])
        rules.append(Rule(**item))
    return rules
