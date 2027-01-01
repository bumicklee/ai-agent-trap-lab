package com.example.trapguard;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import tools.jackson.databind.json.JsonMapper;

/**
 * 함정 목록(traps.json)을 읽는다. 형식은 Python guard-traps가 만드는 것과 같다.
 * 파일이 바뀌면 다음 요청에서 다시 읽는다. 새 함정은 robots.txt와 판정에 바로 반영된다.
 * 교체(rotate): 사용 중인 함정을 새 경로로 바꾼다. 옛 함정은 retired 표시를 달고 페이지와 robots.txt에서
 * 빠지지만, 보관 기간 동안은 계속 함정으로 판정한다. 공격 도구가 기억해 둔 옛 경로로 돌아와도 잡기 위해서다.
 */
public class TrapRegistry {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Trap(String id, String kind, String path, String created, String retired) {
        public Trap(String id, String kind, String path) {
            this(id, kind, path, null, null);
        }

        public boolean active() {
            return retired == null || retired.isBlank();
        }
    }

    /** 교체 결과: 옛 함정과 새 함정 */
    public record Rotation(Trap retired, Trap created) {}

    static final List<String> PREFIXES = List.of("/backup-", "/old-admin/", "/api/v0/debug/", "/internal/export-", "/.env-");
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Canary(String id, String username, String password) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Data(List<Trap> traps, List<Canary> canaries) {}

    private static final JsonMapper MAPPER = JsonMapper.builder().build();
    private final Path path;
    private volatile long loadedAt = -1;
    private volatile List<Trap> traps = List.of();
    private volatile List<Canary> canaries = List.of();

    public TrapRegistry(Path path) {
        this.path = path;
        reloadIfChanged();
    }

    private synchronized void reloadIfChanged() {
        try {
            long modified = Files.getLastModifiedTime(path).toMillis();
            if (modified == loadedAt) return;
            Data d = MAPPER.readValue(path.toFile(), Data.class);
            traps = d.traps() == null ? List.of() : List.copyOf(d.traps());
            canaries = d.canaries() == null ? List.of() : List.copyOf(d.canaries());
            loadedAt = modified;
        } catch (IOException e) {
            throw new UncheckedIOException("함정 목록을 읽지 못했습니다: " + path, e);
        }
    }

    public List<Trap> traps() {
        reloadIfChanged();
        return traps;
    }

    public List<Canary> canaries() {
        reloadIfChanged();
        return canaries;
    }

    /** 사용 중인 함정만(페이지와 헤더에 까는 자리). */
    public List<Trap> active() {
        return traps().stream().filter(Trap::active).toList();
    }

    public List<Trap> byKind(String kind) {
        return active().stream().filter(t -> t.kind().equals(kind)).toList();
    }

    public Optional<Trap> match(String requestPath) {
        return traps().stream()
                .filter(t -> requestPath.equals(t.path()) || requestPath.startsWith(t.path() + "/"))
                .findFirst();
    }

    public Optional<Canary> matchCanary(String username, String password) {
        if (isBlank(username) && isBlank(password)) return Optional.empty();
        return canaries().stream()
                .filter(c -> c.username().equals(username) || c.password().equals(password))
                .findFirst();
    }

    /** 사용 중인 함정 경로를 모두 Disallow에 넣는다. 정상 로봇은 들어오지 않고, 금지 경로를 일부러 찾는 쪽이 걸린다. */
    public String robotsTxt() {
        List<String> lines = new ArrayList<>(List.of("User-agent: *"));
        active().forEach(t -> lines.add("Disallow: " + t.path()));
        return String.join("\n", lines) + "\n";
    }

    /** 가장 최근에 만든 사용 중 함정의 생성 시각. 없으면 null. */
    public java.time.Instant newestActiveCreated() {
        return active().stream().map(Trap::created).filter(c -> c != null && !c.isBlank())
                .map(TrapRegistry::parseTime).max(java.util.Comparator.naturalOrder()).orElse(null);
    }

    static java.time.Instant parseTime(String s) {
        return java.time.OffsetDateTime.parse(s).toInstant();
    }

    /**
     * 사용 중인 함정을 모두 새 경로로 바꾼다. 같은 앞부분(/backup- 등)을 이어 쓰고 토큰만 새로 만든다.
     * 보관 기간(keepDays)이 지난 옛 함정은 이때 지운다. 파일의 다른 값(카나리 계정, 알 수 없는 필드)은 그대로 둔다.
     */
    public synchronized List<Rotation> rotate(int keepDays, java.time.Instant now) {
        try {
            var root = (tools.jackson.databind.node.ObjectNode) MAPPER.readTree(path.toFile());
            var old = root.path("traps");
            var out = MAPPER.createArrayNode();
            java.time.Instant cutoff = now.minus(java.time.Duration.ofDays(keepDays));
            List<Rotation> result = new ArrayList<>();
            List<tools.jackson.databind.node.ObjectNode> fresh = new ArrayList<>();
            String nowText = now.truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
            for (var n : old) {
                var t = (tools.jackson.databind.node.ObjectNode) n;
                String retired = t.path("retired").isString() ? t.path("retired").asString() : null;
                if (retired != null && !retired.isBlank()) {
                    if (parseTime(retired).isAfter(cutoff)) out.add(t);
                    continue;
                }
                String oldPath = t.path("path").asString();
                String prefix = PREFIXES.stream().filter(oldPath::startsWith).findFirst()
                        .orElse(PREFIXES.get((old.size() + fresh.size()) % PREFIXES.size()));
                byte[] b = new byte[6];
                RANDOM.nextBytes(b);
                String token = java.util.HexFormat.of().formatHex(b);
                var nt = MAPPER.createObjectNode();
                nt.put("id", "t-" + token);
                nt.put("kind", t.path("kind").asString());
                nt.put("path", prefix + token);
                nt.put("created", nowText);
                t.put("retired", nowText);
                out.add(t);
                fresh.add(nt);
                result.add(new Rotation(
                        new Trap(t.path("id").asString(), t.path("kind").asString(), oldPath, t.path("created").asString(null), nowText),
                        new Trap("t-" + token, nt.path("kind").asString(), prefix + token, nowText, null)));
            }
            fresh.forEach(out::add);
            root.set("traps", out);
            Path tmp = path.resolveSibling("." + path.getFileName() + ".tmp");
            Files.writeString(tmp, MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(root) + "\n");
            Files.move(tmp, path, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            loadedAt = -1;
            reloadIfChanged();
            return result;
        } catch (IOException e) {
            throw new UncheckedIOException("함정 목록을 쓰지 못했습니다: " + path, e);
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
