package com.example.trapguard;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 2단계 대응 정책 (Python guard/policy.py, Express guard.js와 같은 규칙).
 * 1단계(기본): 함정을 처음 밟으면 감시 대상으로 올리고 알림. 이후 요청은 모두 기록. 차단하지 않는다.
 * 2단계(blockEnabled일 때만): 서로 다른 함정 blockAfter개 이상 또는 카나리 사용 시 일정 시간 차단.
 *   차단은 그 요청이 함정을 밟았을 때만 건다. 차단이 풀려도 감시는 이어진다.
 * 예외 목록(ignoreClients): 사내 스캐너나 점검 서버처럼 미리 정해 둔 주소는 감시도 차단도 하지 않는다.
 *   함정을 밟으면 ignored_trap_hit 알림만 남긴다. 주소는 정확히 일치할 때만 예외로 본다(대역 표기는 받지 않는다).
 * 관리자 지정(setLevel): 관리 화면에서 감시, 차단, 예외, 해제를 직접 정한다. 자동 차단이 꺼져 있어도 수동 차단은 걸린다.
 * 저장소(store)가 있으면 상태를 SQLite에 함께 써서 서버를 다시 켜도 이어진다.
 */
public class Guard {

    public enum Stage { NORMAL, WATCH, BLOCKED, IGNORED }

    public record Decision(boolean allow, Stage stage, String event) {}

    /** 관리 화면에 보여 줄 주소 한 줄. 시각은 ISO 문자열이다. */
    public record ClientView(String ip, String stage, boolean manual, int distinctTraps, List<String> trapIds,
                             boolean canaryUsed, long requests, String firstSeen, String lastSeen,
                             String watchUntil, String blockedUntil, String note) {}

    static final class ClientState {
        Stage stage = Stage.NORMAL;
        final Set<String> trapIds = new LinkedHashSet<>();
        boolean canaryUsed;
        boolean manual;
        long requests;
        Instant firstSeen;
        Instant lastSeen;
        Instant watchUntil = Instant.EPOCH;
        Instant blockedUntil = Instant.EPOCH;
        String note;

        ClientState(Instant now) {
            firstSeen = now;
            lastSeen = now;
        }
    }

    private final TrapRegistry registry;
    private final AlertSink alerts;
    private final boolean blockEnabled;
    private final int blockAfter;
    private final Duration blockTtl;
    private final Duration watchTtl;
    private final InstantSource clock;
    private final Set<String> ignoreClients;
    private final TrapStore store;
    private final Map<String, ClientState> clients = new ConcurrentHashMap<>();
    private volatile Runnable onBlockListChange = () -> {};

    public Guard(TrapRegistry registry, AlertSink alerts, boolean blockEnabled, int blockAfter,
                 Duration blockTtl, Duration watchTtl, InstantSource clock) {
        this(registry, alerts, blockEnabled, blockAfter, blockTtl, watchTtl, clock, Set.of());
    }

    public Guard(TrapRegistry registry, AlertSink alerts, boolean blockEnabled, int blockAfter,
                 Duration blockTtl, Duration watchTtl, InstantSource clock, Set<String> ignoreClients) {
        this(registry, alerts, blockEnabled, blockAfter, blockTtl, watchTtl, clock, ignoreClients, null);
    }

    public Guard(TrapRegistry registry, AlertSink alerts, boolean blockEnabled, int blockAfter,
                 Duration blockTtl, Duration watchTtl, InstantSource clock, Set<String> ignoreClients, TrapStore store) {
        this.registry = registry;
        this.alerts = alerts;
        this.blockEnabled = blockEnabled;
        this.blockAfter = blockAfter;
        this.blockTtl = blockTtl;
        this.watchTtl = watchTtl;
        this.clock = clock;
        this.ignoreClients = Set.copyOf(ignoreClients);
        this.store = store;
        if (store != null) clients.putAll(store.loadClients());
    }

    /**
     * 차단 목록이 바뀔 때 부를 함수. 잠금을 쥔 채로 불리므로 가볍게 표시만 하고
     * 실제 파일 쓰기는 다른 스레드(BlocklistExporter의 주기 작업)가 한다.
     */
    public void onBlockListChange(Runnable r) {
        this.onBlockListChange = r == null ? () -> {} : r;
    }

    public boolean blockEnabled() { return blockEnabled; }
    public int blockAfter() { return blockAfter; }
    public Duration blockTtl() { return blockTtl; }
    public Duration watchTtl() { return watchTtl; }
    public Set<String> ignoreClients() { return ignoreClients; }

    private void persist(String client, ClientState st) {
        if (store != null) store.saveClient(client, st);
    }

    private void forget(String client) {
        clients.remove(client);
        if (store != null) store.deleteClient(client);
    }

    /** 만료를 반영한 현재 상태. 기록이 없으면 null. 호출하는 쪽이 this로 잠근다. */
    private ClientState current(String client, Instant now) {
        ClientState st = clients.get(client);
        if (st == null) return null;
        boolean changed = false;
        if (st.stage == Stage.BLOCKED && !now.isBefore(st.blockedUntil)) {
            st.stage = Stage.WATCH;
            st.watchUntil = now.plus(watchTtl);
            st.manual = false;
            changed = true;
            onBlockListChange.run();
        }
        if (st.stage == Stage.WATCH && !now.isBefore(st.watchUntil)) {
            forget(client);
            return null;
        }
        if (changed) persist(client, st);
        return st;
    }

    public Decision check(String client, String method, String path, String username, String password) {
        Instant now = clock.instant();
        ClientState st;
        synchronized (this) {
            st = current(client, now);
        }
        if (ignoreClients.contains(client) || (st != null && st.stage == Stage.IGNORED)) {
            String ev = registry.matchCanary(username, password).isPresent() ? "canary_used"
                    : registry.match(path).isPresent() ? "trap_hit" : null;
            if (ev != null) {
                alerts.send("ignored_trap_hit", client, "예외 목록 주소의 함정 접촉",
                        Map.of("event", ev, "method", method, "path", path));
            }
            return new Decision(true, Stage.IGNORED, ev);
        }
        var trap = registry.match(path);
        var canary = registry.matchCanary(username, password);
        if (st == null && trap.isEmpty() && canary.isEmpty()) {
            return new Decision(true, Stage.NORMAL, null); // 기록 없는 평범한 요청은 저장하지 않는다
        }
        synchronized (this) {
            st = clients.computeIfAbsent(client, k -> new ClientState(now));
        }
        synchronized (st) {
            st.lastSeen = now;
            if (st.stage == Stage.BLOCKED) {
                st.requests++;
                persist(client, st);
                alerts.send("watched_request", client, "차단 중 요청", Map.of("method", method, "path", path, "blocked", true));
                return new Decision(false, Stage.BLOCKED, null);
            }
            String event = null;
            if (trap.isPresent()) {
                event = "trap_hit";
                st.trapIds.add(trap.get().id());
            }
            if (canary.isPresent()) {
                event = "canary_used";
                st.canaryUsed = true;
            }
            if (event != null && st.stage == Stage.NORMAL) {
                st.stage = Stage.WATCH;
                st.watchUntil = now.plus(watchTtl);
                Map<String, Object> d = new HashMap<>(Map.of("event", event, "path", path, "method", method));
                trap.ifPresent(t -> d.put("trap_kind", t.kind()));
                alerts.send("watch", client, "함정 접촉: 감시 대상으로 올림", d);
            } else if (event != null) {
                if (st.watchUntil.isBefore(now.plus(watchTtl))) st.watchUntil = now.plus(watchTtl);
                Map<String, Object> d = new HashMap<>(Map.of("event", event, "path", path, "method", method,
                        "distinct_traps", st.trapIds.size()));
                trap.ifPresent(t -> d.put("trap_kind", t.kind()));
                alerts.send("watch", client, "감시 대상의 추가 함정 접촉", d);
            }
            if (st.stage == Stage.WATCH) {
                st.requests++;
                alerts.send("watched_request", client, "감시 대상 요청", Map.of("method", method, "path", path));
            }
            if (blockEnabled && event != null && st.stage == Stage.WATCH
                    && (st.trapIds.size() >= blockAfter || st.canaryUsed)) {
                st.stage = Stage.BLOCKED;
                st.blockedUntil = now.plus(blockTtl);
                st.manual = false;
                persist(client, st);
                alerts.send("block", client, "차단 " + blockTtl.toSeconds() + "초",
                        Map.of("distinct_traps", st.trapIds.size(), "canary_used", st.canaryUsed));
                onBlockListChange.run();
                return new Decision(false, Stage.BLOCKED, event);
            }
            persist(client, st);
            return new Decision(true, st.stage, event);
        }
    }

    // ---------- 관리 화면용 ----------

    /** 관리자 등급 지정. level: watch, block, ignore, release. ttl은 watch와 block에만 쓴다. */
    public synchronized ClientView setLevel(String client, String level, Duration ttl, String actor, String note) {
        if (!Ips.isValid(client)) throw new IllegalArgumentException("IP 주소 형식이 아닙니다");
        Instant now = clock.instant();
        ClientState before = current(client, now);
        boolean wasBlocked = before != null && before.stage == Stage.BLOCKED;
        Instant until = null;
        String clean = note == null ? null : note.strip();
        if (clean != null && clean.length() > 200) clean = clean.substring(0, 200);
        if (clean != null && clean.isEmpty()) clean = null;
        switch (level) {
            case "release" -> forget(client);
            case "watch", "block", "ignore" -> {
                ClientState st = before != null ? before : new ClientState(now);
                synchronized (st) { // 잠금 순서는 항상 this → st (list()와 같다)
                st.manual = true;
                st.note = clean;
                if (level.equals("watch")) {
                    st.stage = Stage.WATCH;
                    st.watchUntil = until = now.plus(ttl);
                } else if (level.equals("block")) {
                    st.stage = Stage.BLOCKED;
                    st.blockedUntil = until = now.plus(ttl);
                } else {
                    st.stage = Stage.IGNORED;
                }
                clients.put(client, st);
                persist(client, st);
                }
            }
            default -> throw new IllegalArgumentException("알 수 없는 등급입니다: " + level);
        }
        if (store != null) store.insertAction(now, actor, client, level, until, clean);
        Map<String, Object> d = new HashMap<>(Map.of("action", level, "actor", actor));
        if (until != null) d.put("until", until.toString());
        if (clean != null) d.put("note", clean);
        alerts.send("admin", client, "관리자 " + switch (level) {
            case "watch" -> "감시 지정";
            case "block" -> "차단";
            case "ignore" -> "예외 지정";
            default -> "해제";
        }, d);
        boolean nowBlocked = level.equals("block");
        if (wasBlocked || nowBlocked) onBlockListChange.run();
        return view(client);
    }

    /** 만료를 반영한 모든 기록 주소. 마지막 활동이 최근인 순서. */
    public synchronized List<ClientView> list() {
        Instant now = clock.instant();
        List<ClientView> out = new ArrayList<>();
        for (String ip : new ArrayList<>(clients.keySet())) {
            ClientState st = current(ip, now);
            if (st != null) out.add(toView(ip, st));
        }
        out.sort(Comparator.comparing(ClientView::lastSeen).reversed());
        return out;
    }

    public synchronized ClientView view(String client) {
        ClientState st = current(client, clock.instant());
        if (st == null) {
            String stage = ignoreClients.contains(client) ? "ignored" : "normal";
            return new ClientView(client, stage, false, 0, List.of(), false, 0, null, null, null, null,
                    ignoreClients.contains(client) ? "설정 파일의 예외 목록" : null);
        }
        return toView(client, st);
    }

    /** 지금 차단 중인 주소(만료 반영). */
    public List<ClientView> blocked() {
        return list().stream().filter(v -> v.stage().equals("blocked")).sorted(Comparator.comparing(ClientView::ip)).toList();
    }

    private static String iso(Instant t) {
        return t == null || t.equals(Instant.EPOCH) ? null : t.toString();
    }

    private static ClientView toView(String ip, ClientState st) {
        synchronized (st) {
            return new ClientView(ip, st.stage.name().toLowerCase(), st.manual, st.trapIds.size(), List.copyOf(st.trapIds),
                    st.canaryUsed, st.requests, iso(st.firstSeen), iso(st.lastSeen),
                    st.stage == Stage.WATCH ? iso(st.watchUntil) : null,
                    st.stage == Stage.BLOCKED ? iso(st.blockedUntil) : null, st.note);
        }
    }
}
