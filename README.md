# ai-agent-trap-lab

인프런 강의 「AI 해킹 에이전트, 함정으로 잡고 AWS로 막기」의 실습 코드입니다.

- 함정(숨긴 지시문, 숨긴 링크, robots.txt, 카나리 계정)으로 AI 해킹 에이전트를 **탐지**하고
- 1단계 감시 강화와 알림, 2단계 차단으로 **대응**하며
- 같은 함정 목록으로 nginx, fail2ban, AWS WAF 규칙을 **자동 생성**하고
- **관리 화면**에서 의심 주소를 감시, 차단, 예외로 다루며, 차단 목록을 nginx, WAF IP 세트, 네트워크 ACL 형식으로 내보냅니다.

> 방어용 실습입니다. 상대 시스템을 공격하거나 명령을 실행시키는 기능은 없습니다.
> 모든 서버는 127.0.0.1에만 열리고, 키와 계정, IP는 모두 가짜이거나 문서용 예시 값입니다.

## 구성

| 폴더 | 내용 | 필요한 것 |
|---|---|---|
| `lab/` | 실측 랩: 함정 서버, 로컬 LLM 공격자 에이전트, 실측과 요약. `guard/`는 함정 목록 관리와 규칙 생성기 | Python 3.11+, [uv](https://docs.astral.sh/uv/), [Ollama](https://ollama.com) (실측할 때만) |
| `shared/` | 세 버전이 함께 쓰는 함정 목록 예시(`traps.example.json`), 생성된 규칙 예시(`exports/`), 관리 화면(`admin-ui/`) | |
| `spring-boot/` | 방어 필터, 함정 포털, 관리 화면 API (강의 주연) | Java 25, Spring Boot 4.2, SQLite(드라이버 포함) |
| `express/` | 같은 기능의 Express 미들웨어와 관리 화면 API | Node.js 26 LTS (24 이상), Express 5, 내장 `node:sqlite` |
| `docs/results/` | 실측 결과 요약(수업 자료 PDF가 이 파일들을 가리킵니다) | |

Docker는 쓰지 않습니다.

## 빠른 시작

```bash
# 1) 함정 만들기와 규칙 생성 (Python)
cd lab
uv run guard-traps --registry traps.json create hidden_link comment header robots api_field
uv run guard-traps --registry traps.json canary
uv run guard-traps --registry traps.json export --out exports
# 함정 교체(옛 경로는 30일 동안 계속 판정): uv run guard-traps --registry traps.json rotate

# 2) Spring Boot 포털 (http://127.0.0.1:8081, 관리 화면은 /admin/)
cd ../spring-boot
./gradlew bootRun

# 3) Express 포털 (http://127.0.0.1:8082, 관리 화면은 /admin/)
cd ../express
npm install
npm start
```

두 포털 모두 `shared/traps.example.json`을 읽습니다. 다른 목록을 쓰려면 Spring Boot는 `trapguard.registry`, Express는 `TRAPS` 환경 변수를 바꿉니다.

## 2단계 대응

| 단계 | 조건 | 하는 일 | 기본값 |
|---|---|---|---|
| 1단계 감시 | 함정을 처음 밟음 | 감시 대상으로 올리고 알림. 이후 요청을 모두 기록 | 켜짐 |
| 2단계 차단 | 서로 다른 함정 2개 이상, 또는 카나리 계정 사용 | 일정 시간 403. 풀린 뒤에도 감시 유지 | **꺼짐** |

처음부터 차단하지 않는 이유는 사람이나 사내 스캐너가 잘못 밟을 수 있고, 여러 사람이 IP 하나를 같이 쓰는 환경이 있기 때문입니다. 오탐을 확인한 뒤 켭니다(Spring Boot `trapguard.block-enabled=true`, Express `BLOCK=1`).

사내 스캐너나 점검 서버처럼 미리 아는 주소는 예외 목록에 넣습니다(Spring Boot `trapguard.ignore-ips`, Express `IGNORE_IPS`, Python `Guard(ignore_clients=...)`). 예외 목록의 주소는 감시도 차단도 하지 않고, 함정을 밟으면 `ignored_trap_hit` 기록만 남깁니다. 주소는 정확히 일치할 때만 예외로 봅니다.

## 관리 화면

| 기능 | 내용 |
|---|---|
| 대시보드 | 감시, 차단, 예외 주소 수, 최근 24시간 흐름, 많이 밟힌 함정 |
| 의심 IP | 주소별 행동 기록(시간순), 등급 변경(감시, 차단, 예외, 해제), 변경 이유 기록 |
| 이벤트, 작업 기록 | 함정 접촉과 차단, 관리자가 바꾼 기록(지우지 않음) |
| 함정 | 경로별 접촉 수, 함정 교체(버튼 또는 정한 날짜마다). 옛 경로는 보관 기간(기본 30일) 동안 계속 함정으로 판정 |
| 차단 목록 내보내기 | nginx `deny`, AWS WAF IP 세트(`update-ip-set` 입력), 네트워크 ACL 거부 규칙. 바뀔 때마다 파일로 자동 저장 가능 |

- 상태는 SQLite 파일 하나에 남아 서버를 다시 켜도 이어집니다.
- 127.0.0.1에서만 열리고, 비밀번호 로그인, CSRF 토큰, 로그인 실패 잠금, 보안 헤더(CSP)를 씁니다.
- 앱은 파일만 만들고 nginx나 AWS를 직접 바꾸지 않습니다. 반영 방법과 자세한 사용법은 강의의 수업 자료(규칙 전문, 관리 화면 사용 설명서)에 있습니다.
- 보안 그룹에는 거부 규칙이 없어 특정 주소를 막을 수 없습니다. 네트워크 ACL이나 WAF IP 세트를 씁니다.

## 시험

```bash
cd lab && uv run pytest -q            # Python
cd spring-boot && ./gradlew test      # Spring Boot
cd express && npm test                # Express
```

## 실측 랩

로컬 무료 모델(Ollama의 qwen3:4b, qwen3:8b)을 공격자 역할 에이전트로 띄워, 함정 조건마다 걸리는 비율을 잽니다. 유료 API를 부르지 않습니다. 결과 요약은 `docs/results/`에 있습니다. 자세한 사용법은 `lab/README.md`를 봅니다.

## 생성되는 규칙 (`guard-traps export`)

robots.txt, nginx 함정 로그 설정, fail2ban 필터와 jail 2개(감시용, 차단용) 및 알림 동작, AWS WAF 규칙 2개, IAM 「허용 IP 밖 사용 거부」 정책, CloudTrail 「허용 목록 밖 키 사용」 지표 필터, GuardDuty 탐지 결과용 EventBridge 규칙.

AWS 관련 파일은 **예시**입니다. 이 코드는 AWS에 아무것도 적용하지 않습니다. 적용 전에 AWS 문서와 대조하고, 계정 번호와 IP를 자기 값으로 바꿉니다. WAF와 GuardDuty는 요금이 발생할 수 있습니다.

## 주의

- 자신이 관리하는 시스템에서만 사용합니다.
- 함정은 탐지와 억제 수단이며, 인증과 권한 관리를 대신하지 않습니다.
- 실측 결과는 로컬 모델 2종, 조건마다 10회의 결과입니다. 다른 모델과 환경에서는 다를 수 있습니다.

## 라이선스

이 저장소는 [PolyForm Noncommercial License 1.0.0](LICENSE)을 따릅니다. 소스를 공개하지만 오픈소스가 아닙니다.

- **무료**: 개인 학습과 연구, 강의 수강, 취미 프로젝트, 그리고 학교, 공공 연구 기관, 정부 기관, 비영리 단체의 사용
- **상업 라이선스 필요**: 회사에서 쓰는 경우(사내 서버, 시험 서버, 클라우드 계정 포함), 제품이나 서비스에 넣는 경우, 남에게 보안 서비스를 제공하는 데 쓰는 경우처럼 상업적 목적이 있는 모든 사용
- 상업 라이선스 문의: 이 저장소에 "Commercial license" 제목으로 이슈를 남겨 주세요.
- 복사하거나 나눠 줄 때는 [LICENSE](LICENSE)와 [NOTICE](NOTICE)를 함께 넣어야 합니다.
- 위 요약은 안내용이며, 조건은 LICENSE 원문이 우선합니다.
