# 배포와 운영

배포는 관리 MDC의 Security Manager, MDC별 클러스터 Controller, 노드별 Agent 순서로 진행한다. 모든 구성 요소는 같은 컨테이너 이미지(`deploy/docker/Dockerfile`)를 사용하고 인자만 다르다.

## 1. 키와 인증서

| 용도 | 생성 | 배포 위치 |
|---|---|---|
| 프로젝트 CA | `mdcsec ca init --dir pki --trust-domain mdc.project` | 오프라인 보관, `ca.crt`만 배포 |
| 구성 요소 TLS | `mdcsec ca issue-service --mdc mdc-a --service controller` | Secret `mdcsec-*-tls` (`ca.crt`, `tls.crt`, `tls.key`) |
| IPSec 게이트웨이 | `mdcsec ca issue-gateway --name mdc-a-gw --ip …` | 게이트웨이 `/etc/swanctl/` |
| 게이트 서명키 | `mdcsec gate keygen --name mdc-a` (MDC별) | 개인키는 해당 MDC Controller, 공개키는 Secret `mdcsec-gate-pubkeys` |
| 정책 서명키 | `mdcsec gate keygen --name policy` | 개인키는 정책 관리자, 공개키는 Secret `mdcsec-policy-pubkey` |

개인키는 저장소에 커밋하지 않는다(`.gitignore`가 `*.key.pem`, `pki/`, `keys/`를 제외).

## 2. 설정

설정은 YAML 파일과 `MDCSEC_<SECTION>__<KEY>` 환경 변수로 지정한다. 예: `MDCSEC_AGENT__ID`, `MDCSEC_RESOURCE__NODE_ID`. 기본값은 `src/mdcsec/common/config.py`의 `DEFAULTS`, 예시는 `deploy/k8s/configmap.yaml`과 `examples/config.local.yaml`에 있다.

## 3. Kubernetes

```bash
kubectl apply -k deploy/k8s                    # 각 MDC
kubectl apply -f deploy/k8s/manager.yaml       # 관리 MDC
kubectl apply -f deploy/k8s/tetragon-tracingpolicy.yaml   # Tetragon 사용 시
```

노드 Agent는 다른 사용자 프로세스의 `/proc/<pid>/exe`를 읽기 위해 root와 `SYS_PTRACE`, `DAC_READ_SEARCH`만 사용하며, 나머지 capability는 제거하고 루트 파일시스템은 읽기 전용이다. outbox는 hostPath에 저장되어 Agent 재시작 후에도 전송되지 않은 이벤트와 해시 체인이 유지된다.

## 4. 단계적 적용

1. `agent.dry_run: true`로 탐지만 수행하고 `/v1/events`, `/v1/summary`로 오탐을 검토한다.
2. `agent.learning: true`로 추론 이미지의 프로세스 허용 목록을, `mdcsec policy learn`으로 seccomp 초안을 만든다.
3. 정책 번들을 서명·등록하고 Heartbeat의 정책 해시가 모든 MDC에서 일치하는지 확인한다.
4. 검토가 끝난 뒤 `dry_run: false`로 격리·삭제를 활성화한다(`kube-system`, `mdcsec-system`은 보호).

## 5. 외부 도구

다음 도구가 PATH에 있으면 자동으로 사용하고, 없으면 내장 검사만 수행한다(결과의 `tools` 필드에 표시).

| 도구 | 사용 위치 |
|---|---|
| Trivy | 이미지 취약점·비밀값 검사 병합 |
| git-secrets | 레이어별 비밀값 패턴 검사 |
| cosign | 게이트 사전 검사의 이미지 서명 확인 |
| strongSwan `swanctl` | 터널 상태 수집 |
| Tetragon / Falco | 노드 Agent 수집기 |
