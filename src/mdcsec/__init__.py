"""mdcsec — security agent framework for micro-data-center (MDC) scale-out clouds.

Modules
-------
common      event model, hash chain, signing, configuration
scanner     container image layer analysis: credentials, SBOM, vulnerabilities
dataset     CWE/CVE dataset crawler and container-attack taxonomy tagger
gate        migration security gate: pre-check, signed attestation, arrival check
manager     central Security Manager (log/heartbeat/verification/policy API)
controller  cluster controller: store-and-forward relay, periodic re-scan, policy sync
agent       node agent: collectors, runtime rules, fault-vs-attack analyzer, enforcer
policy      AI-container policy templates (Kyverno, Gatekeeper, NetworkPolicy, seccomp)
routing     project CA, service identity, signed route updates, migration state machine
ipsec       site-to-site IPSec (strongSwan swanctl) configuration and status parsing
patch       Dockerfile remediation and LLM-assisted patch proposals (review required)
"""

__version__ = "0.2.0"
AGENT_VERSION = __version__
