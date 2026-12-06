# Security policy

보안 취약점은 공개 이슈로 등록하지 말고 메인테이너에게 비공개로 알려 주세요. 제보에는 영향받는 버전, 재현 절차, 예상 영향을 포함해 주시면 됩니다. 확인 후 수정 일정과 공개 시점을 제보자와 협의합니다.

Please do not open public issues for security vulnerabilities. Report them privately to the maintainers with the affected version, reproduction steps and expected impact; we will coordinate a fix and disclosure date with you.

## Scope notes

- `mdcsec` never stores or transmits detected secret values; findings carry a redacted preview and a SHA-256 fingerprint. A finding that leaks a raw secret is a security bug.
- Policy bundles, migration attestations and route updates must be rejected unless their signatures verify against configured trust anchors. Any bypass is a security bug.
- The node agent runs with elevated host access (`hostPID`, `SYS_PTRACE`). Issues that let a workload influence the agent beyond producing observations are in scope.
