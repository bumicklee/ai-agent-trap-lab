package com.example.trapguard;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * 지금 차단 중인 주소를 운영 장비 형식으로 만든다. 외부 장비나 AWS를 직접 부르지 않는다.
 *  nginx  : deny 목록. server 블록에서 include 한다.
 *  waf    : aws wafv2 update-ip-set --cli-input-json 형식. Id와 LockToken은 사람이 채운다.
 *  nacl   : 네트워크 ACL 인바운드 거부 규칙 목록(규칙 번호 100부터).
 * exportDir를 정하면 차단 목록이 바뀔 때마다 세 파일을 다시 쓴다(임시 파일에 쓴 뒤 바꿔 끼운다).
 */
public class BlocklistExporter {

    public record Export(String kind, String filename, String contentType, String content, String warning) {}

    private static final Logger log = LoggerFactory.getLogger(BlocklistExporter.class);
    private static final JsonMapper MAPPER = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();
    static final int NACL_SAFE_RULES = 18; // 기본 한도 20개 중 허용 규칙 자리를 남긴다

    private final Guard guard;
    private final String wafIpSetName;
    private final Path exportDir;
    private final AtomicBoolean dirty = new AtomicBoolean(true);
    private volatile String lastSignature = "";
    private volatile Instant writtenAt;

    public BlocklistExporter(Guard guard, String wafIpSetName, String exportDir) {
        this.guard = guard;
        this.wafIpSetName = wafIpSetName;
        this.exportDir = exportDir == null || exportDir.isBlank() ? null : Path.of(exportDir);
        guard.onBlockListChange(() -> dirty.set(true));
    }

    public Path exportDir() { return exportDir; }
    public Instant writtenAt() { return writtenAt; }

    public Map<String, Export> all() {
        List<Guard.ClientView> blocked = guard.blocked();
        Map<String, Export> m = new LinkedHashMap<>();
        m.put("nginx", nginx(blocked));
        m.put("waf", waf(blocked));
        m.put("nacl", nacl(blocked));
        return m;
    }

    Export nginx(List<Guard.ClientView> blocked) {
        StringBuilder b = new StringBuilder();
        b.append("# TrapGuard 차단 목록. 자동으로 만든 파일이니 직접 고치지 마세요.\n");
        b.append("# 만든 시각 ").append(Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)).append(" / 주소 ").append(blocked.size()).append("개\n");
        b.append("# 사용: server { include /etc/nginx/trapguard/blocklist.conf; }\n");
        b.append("# 반영: nginx -t && nginx -s reload\n");
        for (var v : blocked) {
            String until = Instant.parse(v.blockedUntil()).truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
            b.append("deny ").append(v.ip()).append(";  # ").append(until).append("까지, ");
            if (v.manual()) b.append("관리자 지정");
            else if (v.canaryUsed() && v.distinctTraps() == 0) b.append("카나리 사용");
            else b.append("함정 ").append(v.distinctTraps()).append("개").append(v.canaryUsed() ? ", 카나리 사용" : "");
            b.append('\n');
        }
        return new Export("nginx", "blocklist.conf", "text/plain", b.toString(), null);
    }

    Export waf(List<Guard.ClientView> blocked) {
        List<String> v4 = new ArrayList<>();
        List<String> v6 = new ArrayList<>();
        for (var v : blocked) {
            if (Ips.isV4(v.ip())) v4.add(v.ip() + "/32"); else v6.add(v.ip() + "/128");
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("Name", wafIpSetName);
        m.put("Scope", "REGIONAL");
        m.put("Id", "<IP 세트 ID>");
        m.put("LockToken", "<get-ip-set으로 받은 LockToken>");
        m.put("Description", "TrapGuard 차단 목록 " + v4.size() + "개");
        m.put("Addresses", v4);
        String warn = v6.isEmpty() ? null
                : "IPv6 주소 " + v6.size() + "개는 IPv4 세트에 넣을 수 없습니다. IPv6 IP 세트를 따로 만들어 넣으세요: " + String.join(", ", v6);
        return new Export("waf", "waf-ipset.json", "application/json", MAPPER.writeValueAsString(m) + "\n", warn);
    }

    Export nacl(List<Guard.ClientView> blocked) {
        List<Map<String, Object>> rules = new ArrayList<>();
        int n = 100;
        for (var v : blocked) {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("RuleNumber", n++);
            r.put("Protocol", "-1");
            r.put("RuleAction", "deny");
            r.put("Egress", false);
            if (Ips.isV4(v.ip())) r.put("CidrBlock", v.ip() + "/32"); else r.put("Ipv6CidrBlock", v.ip() + "/128");
            rules.add(r);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("NetworkAclId", "<네트워크 ACL ID>");
        m.put("Entries", rules);
        String warn = rules.size() > NACL_SAFE_RULES
                ? "규칙이 " + rules.size() + "개입니다. 네트워크 ACL의 기본 규칙 한도(방향별 20개)를 넘길 수 있으니 WAF IP 세트를 쓰세요."
                : null;
        return new Export("nacl", "nacl-entries.json", "application/json", MAPPER.writeValueAsString(m) + "\n", warn);
    }

    /** 주기 작업에서 부른다. 만료로 목록이 바뀐 경우도 잡기 위해 서명이 다르면 다시 쓴다. */
    public synchronized void refresh() {
        if (exportDir == null) return;
        List<Guard.ClientView> blocked = guard.blocked();
        String sig = String.join(",", blocked.stream().map(v -> v.ip() + "@" + v.blockedUntil()).toList());
        dirty.set(false);
        if (writtenAt != null && sig.equals(lastSignature)) return; // 바뀐 것이 없으면 쓰지 않는다
        try {
            Files.createDirectories(exportDir);
            for (Export e : List.of(nginx(blocked), waf(blocked), nacl(blocked))) {
                Path tmp = exportDir.resolve("." + e.filename() + ".tmp");
                Files.writeString(tmp, e.content());
                Files.move(tmp, exportDir.resolve(e.filename()), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            }
            lastSignature = sig;
            writtenAt = Instant.now();
            log.info("차단 목록 파일을 다시 썼습니다: {} (주소 {}개)", exportDir, blocked.size());
        } catch (IOException ex) {
            dirty.set(true);
            log.error("차단 목록 파일을 쓰지 못했습니다: {}", exportDir, ex);
        }
    }
}
