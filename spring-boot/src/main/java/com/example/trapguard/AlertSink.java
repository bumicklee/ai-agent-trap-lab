package com.example.trapguard;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * 알림. JSONL 파일과 로그에 남기고, 저장소가 있으면 SQLite events 표에도 넣는다(관리 화면이 읽는다).
 * 운영에서는 이 자리에 메일, 메신저, SNS를 붙인다.
 */
public class AlertSink {

    private static final Logger log = LoggerFactory.getLogger(AlertSink.class);
    private static final JsonMapper MAPPER = JsonMapper.builder().build();
    private final Path path;
    private final TrapStore store;

    public AlertSink(Path path) {
        this(path, null);
    }

    public AlertSink(Path path, TrapStore store) {
        this.path = path;
        this.store = store;
    }

    public synchronized void send(String level, String client, String message, Map<String, Object> detail) {
        Instant now = Instant.now();
        Map<String, Object> rec = new LinkedHashMap<>();
        rec.put("ts", now.toString());
        rec.put("level", level);
        rec.put("client", client);
        rec.put("message", message);
        rec.putAll(detail);
        try {
            Files.writeString(path, MAPPER.writeValueAsString(rec) + "\n",
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        if (store != null) {
            store.insertEvent(now, client, level, message, str(detail.get("method")), str(detail.get("path")),
                    str(detail.get("event")), str(detail.get("trap_kind")));
        }
        if (!"watched_request".equals(level)) log.warn("[ALERT:{}] {} {}", level, client, message);
    }

    private static String str(Object o) {
        return o == null ? null : o.toString();
    }

    public List<Map<String, Object>> read() throws IOException {
        if (!Files.exists(path)) return List.of();
        return Files.readAllLines(path).stream().filter(l -> !l.isBlank())
                .map(l -> MAPPER.readValue(l, new TypeReference<Map<String, Object>>() {}))
                .toList();
    }
}
