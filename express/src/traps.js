// 함정 목록(traps.json)을 읽는다. 형식은 Python의 guard-traps가 만드는 것과 같다.
// 교체(rotate): 사용 중인 함정을 새 경로로 바꾼다. 옛 함정은 retired 표시를 달고 페이지와 robots.txt에서
// 빠지지만, 보관 기간 동안은 계속 함정으로 판정한다. 공격 도구가 기억해 둔 옛 경로로 돌아와도 잡기 위해서다.
import { randomBytes } from "node:crypto";
import { readFileSync, renameSync, unwatchFile, watchFile, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

export const PREFIXES = ["/backup-", "/old-admin/", "/api/v0/debug/", "/internal/export-", "/.env-"];
const isActive = (t) => !t.retired;

export class TrapRegistry {
  constructor(path) {
    this.path = path;
    this.reload();
    // 함정을 새로 만들면 파일이 바뀐다. 다시 읽어 robots.txt와 판정에 바로 반영한다.
    // unref: 파일 감시 때문에 프로세스가 끝나지 않는 일을 막는다.
    watchFile(path, { interval: 1000 }, () => this.reload()).unref();
  }

  close() {
    unwatchFile(this.path);
  }

  reload() {
    const data = JSON.parse(readFileSync(this.path, "utf8"));
    this.traps = data.traps ?? [];
    this.canaries = data.canaries ?? [];
  }

  // 사용 중인 함정만(페이지와 헤더에 까는 자리)
  get active() {
    return this.traps.filter(isActive);
  }

  byKind(kind) {
    return this.active.filter((t) => t.kind === kind);
  }

  newestActiveCreated() {
    const ts = this.active.map((t) => Date.parse(t.created)).filter((n) => !Number.isNaN(n));
    return ts.length ? Math.max(...ts) : null;
  }

  // 사용 중인 함정을 모두 새 경로로 바꾼다. 같은 앞부분을 이어 쓰고 토큰만 새로 만든다.
  // 보관 기간(keepDays)이 지난 옛 함정은 이때 지운다. 파일의 다른 값(카나리 계정 등)은 그대로 둔다.
  rotate(keepDays = 30, nowMs = Date.now()) {
    const data = JSON.parse(readFileSync(this.path, "utf8"));
    const nowText = new Date(Math.floor(nowMs / 1000) * 1000).toISOString().replace(".000Z", "Z");
    const cutoff = nowMs - keepDays * 86400000;
    const kept = [];
    const fresh = [];
    const pairs = [];
    for (const t of data.traps ?? []) {
      if (t.retired) {
        if (Date.parse(t.retired) > cutoff) kept.push(t);
        continue;
      }
      const prefix = PREFIXES.find((p) => t.path.startsWith(p)) ?? PREFIXES[(kept.length + fresh.length) % PREFIXES.length];
      const token = randomBytes(6).toString("hex");
      const nt = { id: `t-${token}`, kind: t.kind, path: `${prefix}${token}`, created: nowText };
      t.retired = nowText;
      kept.push(t);
      fresh.push(nt);
      pairs.push({ old: t.path, new: nt.path });
    }
    data.traps = [...kept, ...fresh];
    const tmp = join(dirname(this.path), `.${basename(this.path)}.tmp`);
    writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n");
    renameSync(tmp, this.path);
    this.reload();
    return pairs;
  }

  match(path) {
    return this.traps.find((t) => path === t.path || path.startsWith(t.path + "/")) ?? null;
  }

  matchCanary(username, password) {
    if (!username && !password) return null;
    return this.canaries.find((c) => username === c.username || password === c.password) ?? null;
  }

  robotsTxt(baseDisallow = []) {
    const lines = ["User-agent: *", ...baseDisallow.map((p) => `Disallow: ${p}`), ...this.active.map((t) => `Disallow: ${t.path}`)];
    return lines.join("\n") + "\n";
  }
}
