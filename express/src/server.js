// 실행: TRAPS=../shared/traps.example.json npm start
// 127.0.0.1에만 연다. 차단은 기본으로 꺼져 있다(BLOCK=1로 켬). 차단 시간은 BLOCK_TTL(초, 기본 3600).
// 예외 목록은 IGNORE_IPS에 쉼표로 적는다(예: IGNORE_IPS=192.0.2.10,192.0.2.11). 기본은 비어 있다.
// 관리 화면: http://127.0.0.1:8082/admin/
//   DB=trapguard.db            의심 주소, 이벤트, 관리자 작업을 남길 SQLite 파일
//   ADMIN_PASSWORD=...         비우면 켤 때마다 새로 만들어 콘솔에 한 번 보여 준다
//   CLIENT_IP_HEADER=x-forwarded-for   프록시 뒤일 때만. 비우면 소켓 주소
//   EXPORT_DIR=blocklist       차단 목록 파일을 자동으로 쓸 폴더. 비우면 쓰지 않는다
//   ROTATE_DAYS=7              함정을 며칠마다 새 경로로 바꿀지. 0이면 끈다(관리 화면에서 직접 교체만)
//   RETIRED_KEEP_DAYS=30       교체된 옛 경로를 며칠 동안 계속 함정으로 판정할지
import { createApp } from "./app.js";

const HOST = "127.0.0.1";
const port = Number(process.env.PORT ?? 8082);
const { app } = createApp({
  registryPath: process.env.TRAPS ?? "../shared/traps.example.json",
  alertsPath: process.env.ALERTS ?? "alerts.jsonl",
  blockEnabled: process.env.BLOCK === "1",
  blockTtl: Number(process.env.BLOCK_TTL ?? 3600),
  ignoreClients: (process.env.IGNORE_IPS ?? "").split(",").map((s) => s.trim()).filter(Boolean),
  dbPath: process.env.DB ?? "trapguard.db",
  adminPassword: process.env.ADMIN_PASSWORD ?? "",
  clientIpHeader: process.env.CLIENT_IP_HEADER ?? "",
  exportDir: process.env.EXPORT_DIR ?? "",
  wafIpSetName: process.env.WAF_IPSET_NAME ?? "ai-trap-blocked",
  rotateDays: Number(process.env.ROTATE_DAYS ?? 0),
  retiredKeepDays: Number(process.env.RETIRED_KEEP_DAYS ?? 30),
});
app.listen(port, HOST, () => console.log(`listening http://${HOST}:${port} (block=${process.env.BLOCK === "1"}) admin http://${HOST}:${port}/admin/`));
