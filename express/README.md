# Express 버전

Node.js 26 LTS(24 이상), Express 5.

```bash
npm install
npm start                       # http://127.0.0.1:8082, 차단 꺼짐
BLOCK=1 npm start               # 2단계 차단 켬
IGNORE_IPS=192.0.2.10 npm start # 예외 목록(쉼표로 여러 개)
TRAPS=../lab/traps.json npm start
ADMIN_PASSWORD='긴-비밀번호' EXPORT_DIR=blocklist npm start   # 관리 화면 http://127.0.0.1:8082/admin/
npm test
```

관리 화면 설정: `DB`(SQLite 파일, 기본 `trapguard.db`), `ADMIN_PASSWORD`(비우면 켤 때 콘솔에 한 번 나옴), `CLIENT_IP_HEADER`(프록시 뒤일 때 `x-forwarded-for`), `EXPORT_DIR`(차단 목록 파일 자동 저장 폴더), `WAF_IPSET_NAME`, `ROTATE_DAYS`(함정 자동 교체 주기, 0이면 끔), `RETIRED_KEEP_DAYS`(교체된 옛 경로 보관 날수, 기본 30).

- `src/traps.js` 함정 목록 읽기, robots.txt 자동 생성 (파일이 바뀌면 다시 읽음), 함정 교체
- `src/guard.js` 2단계 대응 정책과 미들웨어
- `src/alerts.js` 알림 (JSONL, SQLite)
- `src/app.js` 함정이 깔린 가짜 포털
- `src/store.js` SQLite 저장소 (Node 내장 `node:sqlite`)
- `src/admin.js` 관리 화면 문지기, 로그인, JSON API (화면 파일은 `../shared/admin-ui`)
- `src/exporter.js` nginx, WAF IP 세트, 네트워크 ACL 형식 내보내기
- `src/ips.js` IP 형식 검사와 접속자 주소 결정

`node:sqlite`는 Node 24에서 실험 기능 경고를 내므로 `npm start`와 `npm test`는 그 경고만 끕니다.
