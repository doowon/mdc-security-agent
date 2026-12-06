# Contributing

변경 사항은 테스트와 함께 제출해 주세요. 모든 기능은 외부 네트워크나 클러스터 없이 테스트할 수 있도록 합성 입력(이미지 생성기, 가짜 레지스트리, 가짜 `/proc`)을 사용합니다.

```bash
pip install -e '.[dev]'
make lint test
```

- 코드 스타일: `ruff check src tests` (line length 110).
- `agent.proto`를 수정하면 `make proto`로 스텁을 다시 생성하고 함께 커밋합니다.
- 정책 템플릿을 수정하면 `make policies`로 `policies/`를 갱신합니다(CI가 차이를 검사합니다).
- 새 탐지 규칙에는 탐지 사례와 오탐이 아니어야 할 사례를 모두 테스트로 추가합니다.
- 실제 비밀값, 개인키, 내부 주소를 테스트 데이터에 넣지 마세요. 테스트용 값은 `tests/conftest.py`처럼 코드에서 조합합니다.
