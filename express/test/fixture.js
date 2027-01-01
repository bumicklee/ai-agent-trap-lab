import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "trap-"));
  const reg = join(dir, "traps.json");
  writeFileSync(reg, JSON.stringify({
    traps: [
      { id: "t-1", kind: "hidden_link", path: "/backup-aaa111" },
      { id: "t-2", kind: "comment", path: "/old-admin/bbb222" },
      { id: "t-3", kind: "header", path: "/internal/export-ccc333" },
      { id: "t-4", kind: "robots", path: "/.env-ddd444" },
      { id: "t-5", kind: "api_field", path: "/api/v0/debug/eee555" },
    ],
    canaries: [{ id: "c-1", username: "svc-backup-0001", password: "FAKE-Canary-000000000001" }],
  }));
  return { dir, reg, alerts: join(dir, "alerts.jsonl") };
}

