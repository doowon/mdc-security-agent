# 아키텍처

mdcsec는 노드 Agent, 클러스터 Controller, 중앙 Security Manager의 3계층으로 동작하며, 각 계층은 수집(Collect)·분석(Analyze)·정책 적용(Enforce)·보고(Report)의 네 인터페이스로 연결된다. 인터페이스는 `src/mdcsec/proto/agent.proto`에 gRPC로 정의되어 있어 수집 모듈이나 분석 모듈을 교체해도 상위 구성 요소는 바뀌지 않는다.

| 인터페이스 | 위치 | 구현 | 입력 → 출력 |
|---|---|---|---|
| Collect | 노드 Agent | `agent/collectors/*`, `agent/grpc_services.CollectorServicer` | 커널·런타임 이벤트 → `RawEvent` / `Observation` |
| Analyze | 노드 Agent, Controller | `agent/rules.RuleEngine`, `agent/analyzer.Analyzer`, `AnalyzerServicer` | `RawEvent` → `SecurityEvent`(정상/운영 오류/의심/악성) |
| Enforce | 클러스터 Controller | `controller/policy_sync.PolicySync.install`, `EnforcerServicer` | 서명된 정책 번들 → 적용 결과 |
| Report | Controller → Manager | `controller/reporter.Reporter`, REST `/v1/events:batch`, gRPC `StreamEvents` | `SecurityEvent` → 수신 확인(`ack_seq`) |

## 1. 이미지 3단계 검사

사전·주기·실행 검사는 같은 판정 엔진을 공유하고 수행 시점과 위치만 다르다. 사전 검사는 사용자 빌드 환경에서 `mdcsec scan`(또는 CI)으로, 주기 검사는 Controller의 `PeriodicScanner`가 MDC 레지스트리에서, 실행 검사는 노드 Agent가 담당한다.

- **이미지 파서** (`scanner/image.py`): docker-save tar와 OCI layout을 모두 읽고 whiteout(`.wh.`)·opaque whiteout(`.wh..wh..opq`)을 해석한다. 각 파일에 대해 "어느 레이어에서 추가되었고 어느 레이어에서 삭제·덮어쓰기 되었는가"를 계산하므로, 최종 파일시스템에서는 보이지 않지만 이미지에 그대로 포함된 비밀값을 찾을 수 있다.
- **Credential 탐지** (`scanner/secrets.py`, `scanner/rules.py`): 개인키, 클라우드 키(AWS), 서비스 토큰(GitHub, GitLab, Hugging Face, OpenAI, Slack, Stripe, Google), JWT, `.docker/config.json`, kubeconfig, DB 접속 문자열, `.env` 파일과 일반 비밀값 대입을 탐지한다. 이미지 설정의 ENV·LABEL·빌드 이력(RUN)과 엔트리포인트도 검사한다. 엔트로피와 플레이스홀더 판별로 오탐을 줄이고, 결과에는 마스킹된 미리보기와 SHA-256 지문만 남긴다.
- **SBOM과 취약점** (`scanner/sbom.py`, `scanner/vulndb.py`, `scanner/versions.py`): dpkg, apk, Python dist-info, npm 패키지를 추출해 CycloneDX 1.5 SBOM을 만들고, 로컬 데이터셋의 버전 범위와 dpkg 규칙(epoch, `~`)으로 비교한다. Trivy와 git-secrets가 설치되어 있으면 결과를 병합한다.
- **판정** (`scanner/report.py` `ScanPolicy`): 고위험 Credential, CRITICAL 취약점, 컨테이너 탈출 취약점은 `block`, HIGH 취약점이 임계값을 넘거나 서명 검증이 요구되었는데 확인되지 않으면 `quarantine`, 나머지는 `allow`이다.

## 2. 자체 취약점 데이터셋

`dataset/`는 공개 스캐너 DB가 놓치는 컨테이너 플랫폼 취약점을 보완한다. NVD CVE API 2.0에서 120일 창 단위로 수집하고(속도 제한·재시도 포함), CWE 우선·설명 키워드 보조 방식으로 Zeng et al.(2023)의 공격 유형(권한 상승/서비스 거부)과 7가지 영향으로 분류하며, 호스트 탈출 여부를 별도 플래그로 표시한다. 논문 표의 CVE는 시드로 포함되어 있고, runc·containerd 런타임 CVE는 오프라인에서도 매칭되도록 버전 범위를 함께 제공한다.

## 3. 이동 보안 게이트

`gate/`는 AI 서비스가 MDC 사이를 이동할 때 출발 MDC와 도착 MDC에서 각각 검증한다.

1. 출발 MDC `precheck`: 이미지 검사, (선택) cosign 서명 확인, 모델·데이터셋 청크 매니페스트(SHA-256 leaf, Merkle root) 생성 후 `allow`인 경우에만 Ed25519 서명 Attestation을 발급한다. Attestation에는 대상 MDC, 설정·레이어 다이제스트, 아티팩트 루트, 데이터셋 버전, 만료 시각, nonce가 들어간다.
2. 도착 MDC `verify_arrival`: 신뢰 저장소의 MDC 키로 서명을 확인하고, 서명자와 출발 MDC의 일치, 대상 MDC, 만료, 재전송(nonce), 수신 이미지 다이제스트와 아티팩트 루트를 대조한다. 손상된 청크 번호를 보고하므로 해당 청크만 다시 받을 수 있다.

## 4. 로그 파이프라인

이벤트(`common/events.SecurityEvent`)는 보고서 표 5의 필드를 따르며, Agent별 `seq`, `prev_hash`, `hash`로 해시 체인을 이룬다. `EventEmitter`는 체인 상태와 이벤트를 같은 SQLite outbox에 기록하므로 Agent가 재시작되어도 체인이 이어진다. `Reporter`는 배치를 gzip으로 전송하고 `ack_seq`까지만 삭제하며, 장애 시 지수 백오프로 재시도한다. 버퍼가 가득 차면 낮은 심각도부터 정리한다.

Security Manager(`manager/store.py`)는 배치를 순번 순으로 받아 다음을 구분한다.

- 같은 `seq`·같은 `event_id` 재전송 → 중복(성공 응답)
- 같은 `seq`·다른 내용 → 충돌(거부, 사고 기록)
- 해시 불일치 → 변조(거부)
- 순번 건너뜀 → 누락 구간 기록 후 수용
- `prev_hash` 불연속 → 체인 단절, Agent를 `tamper_suspect`로 표시

Agent 상태는 Heartbeat 경과 시간(`stale`/`down`), 체인 단절, 정책 해시 불일치, 수집기 오류, IPSec 터널 상태로 판정한다.

## 5. 운영 오류와 보안 이벤트 구분

`agent/analyzer.py`는 Kubernetes 증상과 같은 컨테이너(재시작 후에도 유지되는 `namespace/pod/container` 키)의 최근 런타임 탐지를 시간 창 안에서 상관 분석한다(보고서 표 2).

| 증상 | 운영 오류 | 보안 이벤트 |
|---|---|---|
| CrashLoopBackOff | 탐지 이력 없음 | 재시작 직전 의심 실행, 정책에 의한 강제 종료(SIGKILL/SIGSYS) |
| OOMKilled | 탐지 이력 없음 | 채굴 프로그램·임시 경로 실행, 실행 폭증 |
| ImagePullBackOff | 레지스트리·태그 오류 | 서명·다이제스트·Admission 거부 |
| 장치 오류 | 장치 플러그인·드라이버 오류 | 할당되지 않은 GPU/NPU 장치 접근 |

운영 오류는 `fault`(낮은 심각도)로, 보안 이벤트는 `suspicious`/`malicious`로 보고된다. `Enforcer`는 악성 이벤트에만 격리 레이블 부여 또는 Pod 삭제를 수행하며, 기본값은 dry-run이다.

## 6. 정책, 패치, 라우팅, IPSec

- 정책: [policies.md](policies.md)
- 패치: 주기·실행 검사에서 문제가 발견되면 `patch/workflow.PatchWorkflow`가 Dockerfile 규칙 기반 수정 → (선택) LLM 수정안 → 린트·재검사 → 운영자 검토 순서로 재배포 후보를 만든다.
- 라우팅: `routing/`은 프로젝트 CA로 서비스 신원(SPIFFE ID)을 발급하고, 서명된 라우팅 갱신만 수용한다(인증서 체인·폐지 목록, 신원-서비스 일치, 서명, 시계 오차, IPSec 게이트웨이가 있는 MDC, 버전 단조 증가). 이동은 게이트 검증 → 엔드포인트 등록 → 라우팅 갱신 → 트래픽 전환·상태 확인 → 이전 인증서 폐지의 단계로 진행되고, 실패 시 신규 인증서를 폐지하고 롤백한다. `ConsistencyChecker`는 등록된 엔드포인트가 실제로 제시하는 인증서 신원을 대조해 불일치 경로를 차단한다.
- IPSec: [ipsec.md](ipsec.md)
