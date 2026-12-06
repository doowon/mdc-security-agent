# MDC 간 IPSec 터널

MDC 게이트웨이 사이의 사이트 간 터널은 토폴로지 파일 하나로 정의하고, `mdcsec ipsec render`가 MDC별 strongSwan `swanctl.conf`를 생성한다. 기본 구조는 관리 MDC를 허브로 하는 hub-and-spoke이며, 데이터 이동이 많은 MDC 쌍에는 직접 터널을 추가한다.

```yaml
hub: mdc-a
trust_domain: mdc.project
sites:
  mdc-a: {gateway: 192.0.2.1, subnets: [10.1.0.0/16]}
  mdc-b: {gateway: 192.0.2.2, subnets: [10.2.0.0/16]}
  mdc-c: {gateway: 192.0.2.3, subnets: [10.3.0.0/16]}
direct_tunnels: [[mdc-b, mdc-c]]
```

토폴로지 검증은 허브 존재, 게이트웨이 IP 형식, 보호 대역 중복, 직접 터널의 대상·중복을 확인한다. 스포크는 직접 터널이 없는 MDC의 대역을 허브를 거쳐 접근하도록 traffic selector가 계산된다.

## 파라미터 (보고서 표 8)

| 항목 | 생성 설정 |
|---|---|
| 키 교환 | `version = 2` (IKEv2) |
| 모드 | `mode = tunnel` (ESP) |
| 피어 인증 | `auth = pubkey`, 프로젝트 CA 인증서, `revocation = strict`, CRL `ca.crl` |
| 암호/PRF/DH | IKE `aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256`, ESP `aes256gcm16-ecp384,aes256gcm16-ecp256` (PFS) |
| 키 갱신 | IKE 4시간, CHILD 1시간 |
| 장애 감지 | `dpd_delay = 30s`, `dpd_action = restart`; 스포크는 `start_action = start`, 허브는 `trap` |

게이트웨이 인증서는 `mdcsec ca issue-gateway --name mdc-b-gw --ip 192.0.2.2`로 발급하고, MDC 제거 시 `mdcsec ca revoke`로 폐지한 뒤 CRL을 배포한다.

## 상태 감시

Controller는 `swanctl --list-sas` 출력을 파싱해 터널별 상태, 수립 시간, 송수신 바이트를 Heartbeat에 포함한다. IKE SA가 수립되었더라도 CHILD SA가 설치되지 않았으면 `DEGRADED`로 보고하고, Manager는 해당 Agent를 `tunnel_down`으로 표시한다. 기대 터널이 사라지면 `ipsec.tunnel-down` 이벤트가 생성되고, 그동안의 로그는 outbox에 보관되었다가 터널 복구 후 전송된다.
