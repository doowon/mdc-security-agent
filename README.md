# mdc-security-agent

**마이크로 데이터센터(MDC) 연동 스케일아웃 클라우드를 위한 보안 Agent** — Security agent framework for scale-out clouds built from interconnected micro data centers.

[![ci](https://img.shields.io/badge/tests-pytest-blue)](.github/workflows/ci.yml) [![license](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

이 저장소는 IITP 과제 「세부2: 마이크로 데이터센터 연동 스케일아웃 클라우드 개발」에서 University of Tennessee, Knoxville(UTK)가 수행한 보안 Agent 연구의 2차년도 결과물을 공개 소프트웨어로 정리한 것입니다. 노드 Agent–클러스터 Controller–중앙 Security Manager의 3계층 구조 위에서 이미지 사전·주기·실행 검사, MDC 간 서비스 이동 보안 게이트, 해시 체인 기반 로그 전송, AI 컨테이너 정책, 서비스 신원 기반 라우팅과 IPSec 터널 구성을 하나의 코드베이스로 구현합니다.

> English summary: `mdcsec` checks container images for leaked credentials (layer-aware, including files deleted in later layers) and vulnerable packages, gates AI-service migration between MDCs with signed attestations and chunk-level integrity checks, collects runtime events with eBPF/procfs/Kubernetes collectors, separates operational faults from attacks, ships hash-chained events through a store-and-forward pipeline to a central Security Manager (REST + gRPC), distributes signed policy bundles (Kyverno, Gatekeeper, NetworkPolicy, seccomp), signs service-route updates with a project CA, and renders strongSwan IPSec configurations for the inter-MDC mesh.

---

## 구성 / Architecture

```
            ┌───────────────────────── 중앙 제어 영역 (management MDC) ─────────────────────────┐
            │  Security Manager  (FastAPI REST :8443, gRPC StreamEvents :9444, SQLite + sinks)      │
            │   - agent health / tamper flags   - hash-chain verification   - policy registry      │
            │   - migration attestation records - Kafka / webhook / NDJSON export                   │
            └──────────────▲───────────────────────────────▲────────────────────────────────────────┘
                           │ mTLS (IPSec tunnel)            │
     ┌─────────── MDC-A ───┴───────────┐        ┌─────────── MDC-B ───┴───────────┐
     │ Cluster Controller (Deployment) │        │ Cluster Controller              │
     │  relay + outbox, policy sync,   │◀──────▶│  ...                            │
     │  periodic registry scan, gate   │ IPSec  │                                 │
     │ Node Agent (DaemonSet, per node)│        │ Node Agent                      │
     │  eBPF/procfs/K8s/audit collect, │        │                                 │
     │  rules, fault-vs-attack, enforce│        │                                 │
     └─────────────────────────────────┘        └─────────────────────────────────┘
```

| 패키지 | 역할 | 연차보고서 대응 항목 |
|---|---|---|
| `mdcsec.scanner` | Docker save/OCI 이미지 파서, 레이어 단위 Credential 탐지(삭제된 파일 포함), SBOM(CycloneDX 1.5), 버전 비교(dpkg/일반), 로컬 취약점 DB, Trivy·git-secrets 연동, 허용/차단/격리 판정 | 그림 2·4, 표 3·4 |
| `mdcsec.dataset` | NVD CVE API 2.0 수집기, CWE·키워드 기반 공격 유형/영향 태깅, Zeng et al.(2023) Docker CVE 시드 + 컨테이너 런타임 버전 범위 | 그림 5 |
| `mdcsec.gate` | 이동 보안 게이트: 사전 검사 → Ed25519 서명 Attestation, 도착 MDC 검증(서명·대상·다이제스트·재전송), 모델/데이터셋 청크 Merkle 무결성 | 그림 6 |
| `mdcsec.agent` | 노드 Agent: Tetragon·procfs·Falco·Audit Log·K8s 이벤트 수집, 런타임 규칙, 운영 오류–보안 이벤트 상관 분석, 격리/삭제(dry-run 기본), gRPC Collect/Analyze | 그림 3, 표 1·2 |
| `mdcsec.controller` | 클러스터 Controller: SQLite outbox(해시 체인, 우선순위 기반 정리), 재전송/백오프, 노드 Agent 릴레이, 정책 번들 동기화, 레지스트리 주기 검사 | 그림 3, 표 3 |
| `mdcsec.manager` | 중앙 Security Manager: REST API, gRPC StreamEvents, 순번·해시 체인 검증(중복/누락/충돌/재연결), Agent 상태 판정, 이벤트 싱크 | 표 5·6 |
| `mdcsec.policy` | 학습/추론/전처리 컨테이너별 Kyverno·Gatekeeper·NetworkPolicy·seccomp 템플릿, seccomp 학습기, 서명된 정책 번들 | 표 7 |
| `mdcsec.patch` | Dockerfile 정적 분석·규칙 기반 수정, LLM 수정안(OpenAI 호환, 기본 비활성) 검증, 재검사 후 재배포 후보 생성 | 그림 4 'Update or Patch', 그림 7 |
| `mdcsec.routing` | 프로젝트 CA(P-384, SPIFFE ID), 서명된 라우팅 갱신, 4단계 이동 상태 머신(롤백·구 인증서 폐지), 엔드포인트 신원 일관성 점검 | 그림 8 |
| `mdcsec.ipsec` | MDC 토폴로지 검증, strongSwan `swanctl.conf` 생성(IKEv2, AES-256-GCM, ECP-384, DPD), `swanctl --list-sas` 상태 파싱 | 그림 9, 표 8 |
| `mdcsec.proto` | gRPC 인터페이스 정의: Collect / Analyze / Enforce / Report(StreamEvents) | 표 1·6 |

세부 설계는 [docs/architecture.md](docs/architecture.md), API는 [docs/api.md](docs/api.md), 정책은 [docs/policies.md](docs/policies.md), IPSec은 [docs/ipsec.md](docs/ipsec.md), 배포·키 관리는 [docs/operations.md](docs/operations.md)에 정리되어 있습니다.

## 빠른 시작 / Quick start

Python 3.10 이상이 필요합니다. 아래 예시는 네트워크 없이 합성 이미지로 동작합니다.

```bash
pip install -e '.[dev]'          # server, gRPC, test dependencies
make test                        # 110+ tests, no network needed
python examples/end_to_end_demo.py
```

`end_to_end_demo.py`는 (1) 삭제된 SSH 키와 컨테이너 탈출 취약점이 있는 이미지를 게이트에서 차단하고, (2) 정상 이미지를 MDC-A에서 서명·MDC-B에서 검증하며, (3) 노드 Agent 탐지 결과를 해시 체인 outbox를 거쳐 Security Manager로 전송하고, (4) 서명된 라우팅 갱신으로 서비스를 MDC-B로 전환한 뒤 이전 엔드포인트 인증서를 폐지합니다.

### CLI

```bash
# 이미지 사전 검사 (docker save tar 또는 OCI layout 디렉터리)
mdcsec dataset seed --db vulndb.sqlite                 # 오프라인 시드 (NVD 갱신: --refresh / dataset update)
mdcsec scan image.tar --db vulndb.sqlite --sbom sbom.json
#   exit code 1 = block (CI에서 업로드 차단), --fail-on quarantine|never

# 서비스 이동 게이트
mdcsec gate keygen --name mdc-a --out keys
mdcsec gate precheck --image image.tar --service llm --mdc mdc-a --target mdc-b \
       --key keys/mdc-a.key.pem --artifact weights=model.safetensors --out att.json --manifests-out man.json
mdcsec gate verify --image image.tar --attestation att.json --trust keys --mdc mdc-b \
       --manifests man.json --artifact weights=model.safetensors

# 정책, CA, IPSec, 패치
mdcsec policy render --out policies --namespace ai-workloads
mdcsec policy bundle --dir policies --version 2026.12.1 --key keys/policy.key.pem --out bundle.json
mdcsec ca init --dir pki && mdcsec ca issue-service --dir pki --mdc mdc-a --service llm
mdcsec ipsec render --topology examples/topology.yaml --out ipsec/
mdcsec patch examples/Dockerfile.vulnerable --diff

# 서버 구성 요소
mdcsec manager serve --config config.yaml --grpc-port 9444
mdcsec controller run --config config.yaml
mdcsec agent run --config config.yaml [--grpc 127.0.0.1:9445]
```

### Kubernetes

```bash
make image                                # mdcsec:0.2.0
kubectl apply -k deploy/k8s               # namespace, RBAC, ConfigMap, node agent, controller
kubectl apply -f deploy/k8s/manager.yaml  # management MDC only
```

인증서와 키는 Secret(`mdcsec-*-tls`, `mdcsec-policy-pubkey`, `mdcsec-gate-pubkeys`)으로 주입합니다. 노드 Agent의 강제 조치는 기본적으로 `dry_run: true`이며, 운영 환경에서 탐지 결과를 검토한 뒤 해제하는 것을 권장합니다.

## 검증 / Testing

```bash
make lint && make cov
```

테스트는 합성 이미지(docker-save·OCI, whiteout·opaque whiteout), 가짜 레지스트리(Bearer 토큰 인증), 가짜 `/proc` 트리, Tetragon·Falco·Audit 로그 샘플, `swanctl --list-sas` 출력 등을 사용하며 외부 네트워크나 클러스터 없이 실행됩니다. 실제 Trivy·git-secrets·cosign·strongSwan·Tetragon이 설치된 환경에서는 해당 도구를 자동으로 함께 사용합니다.

## 보안 고려 사항

- 탐지된 비밀값은 원문을 저장·전송하지 않고 마스킹된 미리보기와 SHA-256 지문만 남깁니다.
- LLM 패치 제안은 기본 비활성이며, 사용 시에도 규칙 기반 수정으로 비밀값을 제거한 Dockerfile만 전달하고, 결과는 재검사를 통과해야 재배포 후보가 됩니다(운영자 검토 필수).
- 정책 번들과 Attestation은 서명 검증 후에만 적용되며, 정책 버전명·번들 경로는 경로 조작을 차단합니다.

취약점 제보 절차는 [SECURITY.md](SECURITY.md)를 참고하세요.

## 라이선스 / Acknowledgement

Apache License 2.0 — [LICENSE](LICENSE), [NOTICE](NOTICE).

이 소프트웨어는 정보통신기획평가원(IITP)의 지원을 받아 수행된 연구 결과물입니다. 사사 문구와 과제 번호는 [NOTICE](NOTICE)를 참고하세요.
