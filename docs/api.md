# API

Security Manager는 REST(FastAPI)와 gRPC를 함께 제공한다. 모든 요청은 mTLS를 전제로 하며, 추가로 Agent별 Bearer 토큰(SHA-256 해시로 저장)과 관리자 토큰을 설정할 수 있다.

## REST (보고서 표 6)

| 메서드 | 경로 | 설명 |
|---|---|---|
| `POST` | `/v1/agents/{agent_id}/heartbeat` | Agent 상태 보고. 응답의 `expected_policy_hash`로 정책 불일치를 알 수 있다. |
| `POST` | `/v1/events:batch` | 이벤트 일괄 전송. `Content-Encoding: gzip` 지원, 최대 32 MiB. 응답 `BatchResult` |
| `GET` | `/v1/agents/{agent_id}/status` | Agent 상태(`ok`, `stale`, `down`, `tamper_suspect`, `policy_mismatch`, `tunnel_down`, `collector_error`) |
| `GET` | `/v1/agents` | 전체 Agent 상태 |
| `GET` | `/v1/events` | 이벤트 조회(`agent_id`, `category`, `min_severity`, `since`, `mdc_id`, `limit`) |
| `GET` | `/v1/incidents` | 해시 체인 사고(중복 충돌, 누락, 변조, 체인 단절) |
| `POST` | `/v1/verifications` | 이동 게이트 Attestation 검증 결과 등록(서명은 Manager가 다시 확인) |
| `GET` | `/v1/verifications` | 검증 기록 조회 |
| `POST` | `/v1/policies` | 서명된 정책 번들 등록(관리자 토큰) |
| `GET` | `/v1/policies/{version}` | 정책 번들 조회(`latest` 가능) |
| `GET` | `/v1/summary` | 상태·카테고리별 집계와 최근 고위험 이벤트 |

`BatchResult` 예:

```json
{"accepted": 2, "duplicates": 2, "rejected": 0, "ack_seq": 5, "gaps": [], "accepted_seqs": [4, 5],
 "chain_ok": true, "problems": []}
```

클러스터 Controller의 릴레이(`controller/relay.py`)는 노드 Agent에 같은 `/v1/events:batch`, `/v1/agents/{id}/heartbeat` 경로를 제공하고, 받은 이벤트를 outbox에 저장한 뒤 Manager로 전달한다.

## gRPC (`mdcsec.v1`)

| 서비스 | RPC | 용도 |
|---|---|---|
| `Collector` | `Collect(CollectRequest) → stream Observation` | 노드 수집기 출력 스트림 |
| `Analyzer` | `Analyze(stream Observation) → stream Event` | 규칙·상관 분석 결과(체인 미부여, `seq=0`) |
| `Enforcer` | `Enforce(PolicyBundle) → EnforceResult` | 서명된 정책 번들 검증·설치·적용 |
| `SecurityManager` | `StreamEvents(stream EventBatch) → stream BatchAck` | 고위험 이벤트 실시간 전송 |

스텁은 `make proto`로 다시 생성한다. Python 클라이언트 예:

```python
import grpc
from mdcsec.manager.grpc_server import stream_batches

with grpc.secure_channel("manager:9444", grpc.ssl_channel_credentials(ca, key, cert)) as ch:
    acks = stream_batches(ch, [(agent_id, events)])
```

## 이벤트 스키마 (보고서 표 5)

| 필드 | 설명 |
|---|---|
| `event_id`, `seq` | 이벤트 ID, Agent별 순번 |
| `timestamp` | 발생 시각(UNIX 초, UTC) |
| `resource.mdc_id/cluster_id/node_id/accelerator_id` | 운영 DB 자원 계층 식별자 |
| `agent_id`, `agent_version`, `policy_version` | 생성 Agent와 적용 정책 |
| `source` | `ebpf`, `procfs`, `k8s_event`, `audit_log`, `image_scan`, `periodic_scan`, `migration_gate`, `routing`, `ipsec`, `policy`, `analyzer` |
| `category`, `severity` | `normal/fault/suspicious/malicious`, `info…critical` |
| `kind` | 예: `runtime.crypto-miner`, `correlated.oom`, `fault.image-pull`, `periodic.scan.block` |
| `subject` | Pod, 네임스페이스, 컨테이너, 이미지 다이제스트 |
| `detail` | 이벤트별 상세(JSON) |
| `prev_hash`, `hash` | 해시 체인(SHA-256, 정규화 JSON) |
