// 지금 차단 중인 주소를 운영 장비 형식으로 만든다. 외부 장비나 AWS를 직접 부르지 않는다.
//  nginx : deny 목록. server 블록에서 include 한다.
//  waf   : aws wafv2 update-ip-set --cli-input-json 형식. Id와 LockToken은 사람이 채운다.
//  nacl  : 네트워크 ACL 인바운드 거부 규칙 목록(규칙 번호 100부터).
// exportDir를 정하면 차단 목록이 바뀔 때마다 세 파일을 다시 쓴다(임시 파일에 쓴 뒤 바꿔 끼운다).
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isV4 } from "./ips.js";

export const NACL_SAFE_RULES = 18; // 기본 한도 20개 중 허용 규칙 자리를 남긴다
const sec = (s) => (s ? s.replace(/\.\d+Z$/, "Z") : s);

export class BlocklistExporter {
  constructor(guard, { wafIpSetName = "ai-trap-blocked", exportDir = "" } = {}) {
    this.guard = guard;
    this.wafIpSetName = wafIpSetName;
    this.exportDir = exportDir || null;
    this.dirty = true;
    this.lastSignature = "";
    this.writtenAt = null;
    guard.onBlockListChange = () => { this.dirty = true; };
  }

  all() {
    const b = this.guard.blocked();
    return { nginx: this.nginx(b), waf: this.waf(b), nacl: this.nacl(b) };
  }

  nginx(blocked) {
    const lines = [
      "# TrapGuard 차단 목록. 자동으로 만든 파일이니 직접 고치지 마세요.",
      `# 만든 시각 ${sec(new Date().toISOString())} / 주소 ${blocked.length}개`,
      "# 사용: server { include /etc/nginx/trapguard/blocklist.conf; }",
      "# 반영: nginx -t && nginx -s reload",
      ...blocked.map((v) => {
        const why = v.manual ? "관리자 지정" : v.canaryUsed && v.distinctTraps === 0 ? "카나리 사용" : `함정 ${v.distinctTraps}개${v.canaryUsed ? ", 카나리 사용" : ""}`;
        return `deny ${v.ip};  # ${sec(v.blockedUntil)}까지, ${why}`;
      }),
    ];
    return { kind: "nginx", filename: "blocklist.conf", contentType: "text/plain", content: lines.join("\n") + "\n", warning: null };
  }

  waf(blocked) {
    const v4 = blocked.filter((v) => isV4(v.ip)).map((v) => `${v.ip}/32`);
    const v6 = blocked.filter((v) => !isV4(v.ip)).map((v) => `${v.ip}/128`);
    const body = { Name: this.wafIpSetName, Scope: "REGIONAL", Id: "<IP 세트 ID>", LockToken: "<get-ip-set으로 받은 LockToken>", Description: `TrapGuard 차단 목록 ${v4.length}개`, Addresses: v4 };
    const warning = v6.length ? `IPv6 주소 ${v6.length}개는 IPv4 세트에 넣을 수 없습니다. IPv6 IP 세트를 따로 만들어 넣으세요: ${v6.join(", ")}` : null;
    return { kind: "waf", filename: "waf-ipset.json", contentType: "application/json", content: JSON.stringify(body, null, 2) + "\n", warning };
  }

  nacl(blocked) {
    const Entries = blocked.map((v, i) => ({ RuleNumber: 100 + i, Protocol: "-1", RuleAction: "deny", Egress: false, ...(isV4(v.ip) ? { CidrBlock: `${v.ip}/32` } : { Ipv6CidrBlock: `${v.ip}/128` }) }));
    const warning = Entries.length > NACL_SAFE_RULES ? `규칙이 ${Entries.length}개입니다. 네트워크 ACL의 기본 규칙 한도(방향별 20개)를 넘길 수 있으니 WAF IP 세트를 쓰세요.` : null;
    return { kind: "nacl", filename: "nacl-entries.json", contentType: "application/json", content: JSON.stringify({ NetworkAclId: "<네트워크 ACL ID>", Entries }, null, 2) + "\n", warning };
  }

  // 주기 작업에서 부른다. 만료로 목록이 바뀐 경우도 잡기 위해 서명이 다르면 다시 쓴다.
  refresh() {
    if (!this.exportDir) return;
    const blocked = this.guard.blocked();
    const sig = blocked.map((v) => `${v.ip}@${v.blockedUntil}`).join(",");
    this.dirty = false;
    if (this.writtenAt && sig === this.lastSignature) return; // 바뀐 것이 없으면 쓰지 않는다
    try {
      mkdirSync(this.exportDir, { recursive: true });
      for (const e of [this.nginx(blocked), this.waf(blocked), this.nacl(blocked)]) {
        const tmp = join(this.exportDir, `.${e.filename}.tmp`);
        writeFileSync(tmp, e.content);
        renameSync(tmp, join(this.exportDir, e.filename));
      }
      this.lastSignature = sig;
      this.writtenAt = new Date().toISOString();
    } catch (err) {
      this.dirty = true;
      console.error(`차단 목록 파일을 쓰지 못했습니다: ${this.exportDir}`, err.message);
    }
  }
}
