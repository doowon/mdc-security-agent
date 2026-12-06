# Changelog

## 0.2.0 — 2nd-year release (2026-12)

- Image checks: layer-aware credential detection (including files removed by later layers, ENV/LABEL/history), SBOM (CycloneDX 1.5), dpkg/generic version ranges, local vulnerability dataset, Trivy and git-secrets integration, allow/quarantine/block decisions.
- Dataset: NVD CVE API 2.0 collector, CWE/keyword tagging by Zeng et al. (2023) attack types and impacts, container-escape flag, offline seed with runtime version ranges.
- Migration gate: signed attestations (Ed25519), arrival verification (signer, target, digests, expiry, replay), chunk-level Merkle integrity for models and datasets.
- Node agent: Tetragon, procfs, Falco, Kubernetes audit and event collectors; runtime rules; fault-versus-attack correlation; dry-run enforcement.
- Log pipeline: hash-chained events, SQLite outbox with prioritized pruning, retry/backoff, controller relay, Security Manager REST API and gRPC StreamEvents, duplicate/gap/conflict/tamper handling, agent health flags.
- gRPC Collect / Analyze / Enforce / Report interfaces.
- Policies: Kyverno, Gatekeeper, NetworkPolicy and seccomp templates for training/inference/preprocessing containers, seccomp learner, signed policy bundles with atomic install.
- Patch workflow: Dockerfile lint and rule-based fixes, optional LLM proposals with validation and re-scan, review records.
- Routing: project CA with SPIFFE service identities, signed route updates, four-step migration with rollback and revocation, endpoint identity checks.
- IPSec: topology validation, strongSwan swanctl.conf generation (IKEv2, AES-256-GCM, ECP-384, DPD), `swanctl --list-sas` monitoring.
