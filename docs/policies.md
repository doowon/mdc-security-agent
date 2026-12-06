# AI 컨테이너 보안 정책

정책은 코드로 생성·서명·배포한다. `mdcsec policy render`는 학습(`training`), 추론(`inference`), 데이터 전처리(`preprocess`) 컨테이너에 대해 보고서 표 7의 세 계층 정책을 만든다. 컨테이너 유형은 Pod 레이블 `mdcsec.io/profile`로 지정한다.

| 계층 | 생성 파일 | 내용 |
|---|---|---|
| 배포 시점 | `kyverno/*.yaml`, `gatekeeper/mdcsec-gatekeeper.yaml` | 게이트 승인 어노테이션 요구, 특권 실행 금지, 모든 capability 제거, hostPath는 가속기 장치만 허용, seccomp 프로파일 강제, 추론 컨테이너 읽기 전용 루트, 전처리 컨테이너 원본 데이터 읽기 전용, (cosign 공개키 지정 시) 이미지 서명 검증 |
| 실행 시점 | `seccomp/mdcsec/*.json` + 노드 Agent 규칙 | 유형별 시스템 콜 허용 목록(`mount`, `ptrace`, `bpf`, `kexec_load` 등은 항상 금지), 할당된 장치만 접근, 추론 컨테이너 프로세스 허용 목록(drift), 전처리 컨테이너 다운로드·임시 경로 실행 탐지 |
| 네트워크 | `networkpolicy/<namespace>.yaml` | 기본 거부(DNS만 허용), 학습은 데이터·모델 저장소와 학습 Pod 간 집합 통신, 추론은 서비스 게이트웨이 유입과 모델 레지스트리, 전처리는 데이터 저장소만, 격리 레이블 Pod 전면 차단 |

## seccomp 학습

신규 컨테이너는 관찰 모드에서 실제 시스템 콜을 수집해 초안을 만들고, 검토 후 강제 모드로 전환한다.

```bash
mdcsec policy learn --profile inference --tetragon --input tetragon-syscalls.jsonl --out inference.json
```

결과에는 금지 시스템 콜 관측 목록(`rejected_forbidden`)과 기본 프로파일 대비 추가·미사용 목록이 포함된다.

## 서명과 배포

```bash
mdcsec gate keygen --name policy --out keys                     # Ed25519
mdcsec policy bundle --dir policies --version 2026.12.1 --key keys/policy.key.pem --out bundle.json
mdcsec policy upload --file bundle.json --manager https://manager:8443 --token $ADMIN --ca ca.crt
```

Manager는 서명을 검증한 번들만 등록하고, Controller는 `latest`를 주기적으로 받아 다시 검증한 뒤 `versions/<version>`에 풀고 `current` 심볼릭 링크를 원자적으로 교체한다. 적용된 정책의 해시는 Heartbeat로 보고되어 Manager가 MDC 간 정책 불일치를 표시한다.
