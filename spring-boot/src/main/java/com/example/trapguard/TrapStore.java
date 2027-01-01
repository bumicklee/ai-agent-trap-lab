package com.example.trapguard;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SQLite 저장소. 파일 하나에 세 가지를 남긴다.
 *  clients : 지금 감시, 차단, 예외 중인 주소의 상태(서버를 다시 켜도 이어진다)
 *  events  : 함정 접촉, 차단, 감시 대상 요청 같은 이벤트
 *  actions : 관리자가 등급을 바꾼 기록(지우지 않는다)
 * 시각은 모두 1970년부터 센 밀리초로 저장한다. 연결 하나를 잠금으로 나눠 쓴다(실습 규모 기준).
 */
public class TrapStore implements AutoCloseable {

    public record EventRow(long id, Instant ts, String client, String level, String message,
                           String method, String path, String event, String trapKind) {}

    public record ActionRow(long id, Instant ts, String actor, String client, String action,
                            Instant until, String note) {}

    public record TrapCount(String path, long hits, long clients) {}

    private final Connection conn;

    public TrapStore(String file) {
        try {
            conn = DriverManager.getConnection("jdbc:sqlite:" + file);
            try (Statement s = conn.createStatement()) {
                s.execute("PRAGMA journal_mode=WAL");
                s.execute("PRAGMA busy_timeout=3000");
                s.execute("""
                    CREATE TABLE IF NOT EXISTS clients (
                      ip TEXT PRIMARY KEY, stage TEXT NOT NULL, manual INTEGER NOT NULL DEFAULT 0,
                      trap_ids TEXT NOT NULL DEFAULT '', canary_used INTEGER NOT NULL DEFAULT 0,
                      requests INTEGER NOT NULL DEFAULT 0, first_seen INTEGER, last_seen INTEGER,
                      watch_until INTEGER NOT NULL DEFAULT 0, blocked_until INTEGER NOT NULL DEFAULT 0, note TEXT)""");
                s.execute("""
                    CREATE TABLE IF NOT EXISTS events (
                      id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, client TEXT NOT NULL,
                      level TEXT NOT NULL, message TEXT, method TEXT, path TEXT, event TEXT, trap_kind TEXT)""");
                s.execute("CREATE INDEX IF NOT EXISTS events_client_ts ON events(client, ts)");
                s.execute("CREATE INDEX IF NOT EXISTS events_ts ON events(ts)");
                s.execute("""
                    CREATE TABLE IF NOT EXISTS actions (
                      id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
                      client TEXT NOT NULL, action TEXT NOT NULL, until INTEGER, note TEXT)""");
            }
        } catch (SQLException e) {
            throw new IllegalStateException("SQLite 파일을 열지 못했습니다: " + file, e);
        }
    }

    // ---------- 주소 상태 ----------
    public synchronized void saveClient(String ip, Guard.ClientState st) {
        String sql = """
            INSERT INTO clients(ip, stage, manual, trap_ids, canary_used, requests, first_seen, last_seen, watch_until, blocked_until, note)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(ip) DO UPDATE SET stage=excluded.stage, manual=excluded.manual, trap_ids=excluded.trap_ids,
              canary_used=excluded.canary_used, requests=excluded.requests, first_seen=excluded.first_seen,
              last_seen=excluded.last_seen, watch_until=excluded.watch_until, blocked_until=excluded.blocked_until, note=excluded.note""";
        try (PreparedStatement p = conn.prepareStatement(sql)) {
            p.setString(1, ip);
            p.setString(2, st.stage.name());
            p.setInt(3, st.manual ? 1 : 0);
            p.setString(4, String.join(",", st.trapIds));
            p.setInt(5, st.canaryUsed ? 1 : 0);
            p.setLong(6, st.requests);
            p.setLong(7, st.firstSeen.toEpochMilli());
            p.setLong(8, st.lastSeen.toEpochMilli());
            p.setLong(9, st.watchUntil.toEpochMilli());
            p.setLong(10, st.blockedUntil.toEpochMilli());
            p.setString(11, st.note);
            p.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized void deleteClient(String ip) {
        try (PreparedStatement p = conn.prepareStatement("DELETE FROM clients WHERE ip=?")) {
            p.setString(1, ip);
            p.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized Map<String, Guard.ClientState> loadClients() {
        Map<String, Guard.ClientState> out = new LinkedHashMap<>();
        try (Statement s = conn.createStatement(); ResultSet r = s.executeQuery("SELECT * FROM clients")) {
            while (r.next()) {
                var st = new Guard.ClientState(Instant.ofEpochMilli(r.getLong("first_seen")));
                st.stage = Guard.Stage.valueOf(r.getString("stage"));
                st.manual = r.getInt("manual") == 1;
                String ids = r.getString("trap_ids");
                if (ids != null && !ids.isBlank()) st.trapIds.addAll(Arrays.asList(ids.split(",")));
                st.canaryUsed = r.getInt("canary_used") == 1;
                st.requests = r.getLong("requests");
                st.lastSeen = Instant.ofEpochMilli(r.getLong("last_seen"));
                st.watchUntil = Instant.ofEpochMilli(r.getLong("watch_until"));
                st.blockedUntil = Instant.ofEpochMilli(r.getLong("blocked_until"));
                st.note = r.getString("note");
                out.put(r.getString("ip"), st);
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }

    // ---------- 이벤트 ----------
    public synchronized void insertEvent(Instant ts, String client, String level, String message,
                                         String method, String path, String event, String trapKind) {
        try (PreparedStatement p = conn.prepareStatement(
                "INSERT INTO events(ts, client, level, message, method, path, event, trap_kind) VALUES(?,?,?,?,?,?,?,?)")) {
            p.setLong(1, ts.toEpochMilli());
            p.setString(2, client);
            p.setString(3, level);
            p.setString(4, message);
            p.setString(5, method);
            p.setString(6, path);
            p.setString(7, event);
            p.setString(8, trapKind);
            p.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    /** level: all(전체), important(요청 기록 제외), 또는 이벤트 종류 하나. client가 null이면 모든 주소. */
    public synchronized List<EventRow> events(String client, String level, int limit) {
        StringBuilder sql = new StringBuilder("SELECT * FROM events WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (client != null) { sql.append(" AND client=?"); args.add(client); }
        if ("important".equals(level)) sql.append(" AND level<>'watched_request'");
        else if (level != null && !"all".equals(level)) { sql.append(" AND level=?"); args.add(level); }
        sql.append(" ORDER BY ts DESC, id DESC LIMIT ?");
        args.add(Math.max(1, Math.min(limit, 1000)));
        List<EventRow> out = new ArrayList<>();
        try (PreparedStatement p = conn.prepareStatement(sql.toString())) {
            for (int i = 0; i < args.size(); i++) p.setObject(i + 1, args.get(i));
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    out.add(new EventRow(r.getLong("id"), Instant.ofEpochMilli(r.getLong("ts")), r.getString("client"),
                            r.getString("level"), r.getString("message"), r.getString("method"), r.getString("path"),
                            r.getString("event"), r.getString("trap_kind")));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }

    /** since 이후 이벤트를 한 시간 단위로 센다. 결과: [시간 칸 번호][함정 접촉, 감시 대상 요청, 차단] */
    public synchronized long[][] hourly(Instant since, int hours) {
        long[][] out = new long[hours][3];
        long base = since.toEpochMilli();
        try (PreparedStatement p = conn.prepareStatement(
                "SELECT (ts - ?) / 3600000 AS b, level, COUNT(*) AS n FROM events WHERE ts >= ? GROUP BY b, level")) {
            p.setLong(1, base);
            p.setLong(2, base);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    int b = r.getInt("b");
                    if (b < 0 || b >= hours) continue;
                    int col = switch (r.getString("level")) {
                        case "watch" -> 0;
                        case "watched_request" -> 1;
                        case "block" -> 2;
                        default -> -1;
                    };
                    if (col >= 0) out[b][col] += r.getLong("n");
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }

    /** since 이후 [전체 이벤트, 함정 접촉(watch), 카나리 사용] */
    public synchronized long[] counts(Instant since) {
        try (PreparedStatement p = conn.prepareStatement("""
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN level='watch' THEN 1 ELSE 0 END) AS traps,
                       SUM(CASE WHEN level='watch' AND event='canary_used' THEN 1 ELSE 0 END) AS canary
                FROM events WHERE ts >= ?""")) {
            p.setLong(1, since.toEpochMilli());
            try (ResultSet r = p.executeQuery()) {
                r.next();
                return new long[] { r.getLong("total"), r.getLong("traps"), r.getLong("canary") };
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized List<TrapCount> topTraps(int limit) {
        List<TrapCount> out = new ArrayList<>();
        try (PreparedStatement p = conn.prepareStatement("""
                SELECT path, COUNT(*) AS hits, COUNT(DISTINCT client) AS clients FROM events
                WHERE level='watch' AND event='trap_hit' AND path IS NOT NULL
                GROUP BY path ORDER BY hits DESC LIMIT ?""")) {
            p.setInt(1, limit);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) out.add(new TrapCount(r.getString("path"), r.getLong("hits"), r.getLong("clients")));
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }

    /** 경로별 함정 접촉 수와 마지막 접촉 시각(밀리초). 결과: 경로 → [횟수, 마지막 시각] */
    public synchronized Map<String, long[]> trapHits() {
        Map<String, long[]> out = new LinkedHashMap<>();
        try (Statement s = conn.createStatement(); ResultSet r = s.executeQuery(
                "SELECT path, COUNT(*) AS hits, MAX(ts) AS last FROM events WHERE level IN ('watch','ignored_trap_hit') AND path IS NOT NULL GROUP BY path")) {
            while (r.next()) out.put(r.getString("path"), new long[] { r.getLong("hits"), r.getLong("last") });
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }

    // ---------- 관리자 작업 ----------
    public synchronized void insertAction(Instant ts, String actor, String client, String action, Instant until, String note) {
        try (PreparedStatement p = conn.prepareStatement(
                "INSERT INTO actions(ts, actor, client, action, until, note) VALUES(?,?,?,?,?,?)")) {
            p.setLong(1, ts.toEpochMilli());
            p.setString(2, actor);
            p.setString(3, client);
            p.setString(4, action);
            if (until == null) p.setNull(5, java.sql.Types.INTEGER); else p.setLong(5, until.toEpochMilli());
            p.setString(6, note);
            p.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized List<ActionRow> actions(String client, int limit) {
        String sql = "SELECT * FROM actions" + (client == null ? "" : " WHERE client=?") + " ORDER BY id DESC LIMIT ?";
        List<ActionRow> out = new ArrayList<>();
        try (PreparedStatement p = conn.prepareStatement(sql)) {
            int i = 1;
            if (client != null) p.setString(i++, client);
            p.setInt(i, Math.max(1, Math.min(limit, 1000)));
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    long u = r.getLong("until");
                    Instant until = r.wasNull() ? null : Instant.ofEpochMilli(u);
                    out.add(new ActionRow(r.getLong("id"), Instant.ofEpochMilli(r.getLong("ts")), r.getString("actor"),
                            r.getString("client"), r.getString("action"), until, r.getString("note")));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }

    @Override
    public synchronized void close() throws SQLException {
        conn.close();
    }
}
