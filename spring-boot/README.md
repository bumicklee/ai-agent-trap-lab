# Spring Boot 버전

Java 25, Spring Boot 4.2, SQLite(sqlite-jdbc).

```bash
./gradlew bootRun     # http://127.0.0.1:8081, 차단 꺼짐
                      # 관리 화면 http://127.0.0.1:8081/admin/ (비밀번호는 켤 때 로그에 한 번 나옴)
./gradlew test
```

설정은 `src/main/resources/application.properties`의 `trapguard.*`입니다.

| 설정 | 뜻 |
|---|---|
| `block-enabled` | 2단계 자동 차단 (기본 꺼짐) |
| `ignore-ips` | 예외 목록 |
| `db` | SQLite 파일 (기본 `trapguard.db`) |
| `admin-password` | 관리자 비밀번호. 운영에서는 환경 변수 `TRAPGUARD_ADMIN_PASSWORD`로 |
| `client-ip-header` | 프록시 뒤일 때 `X-Forwarded-For` (마지막 값만 믿음) |
| `export-dir` | 차단 목록 파일 3개를 자동으로 쓸 폴더 |
| `rotate-days` | 함정 자동 교체 주기(일). 0이면 끔 |
| `retired-keep-days` | 교체된 옛 경로를 계속 함정으로 판정할 날수 (기본 30) |

- `TrapRegistry` 함정 목록 읽기, robots.txt 자동 생성 (파일이 바뀌면 다시 읽음)
- `Guard` 2단계 대응 정책, 관리자 등급 지정, 상태 저장
- `TrapStore` SQLite 저장소 (주소 상태, 이벤트, 관리자 작업)
- `TrapGuardFilter` 모든 요청 앞의 판정 필터 (`/admin`은 제외)
- `AlertSink` 알림 (JSONL, 로그, SQLite)
- `AdminFilter`, `AdminAuth`, `AdminApiController` 관리 화면 문지기, 로그인, JSON API
- `BlocklistExporter` nginx, WAF IP 세트, 네트워크 ACL 형식 내보내기
- `TrapRotator` 함정 교체(관리 화면 버튼, 주기 작업)
- `PortalController` 함정이 깔린 가짜 포털

관리 화면 파일은 Express와 같이 `../shared/admin-ui`를 쓰며, 빌드할 때 `static/admin`으로 복사됩니다.
