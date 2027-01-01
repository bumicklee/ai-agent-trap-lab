package com.example.trapguard;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 함정 교체. 관리 화면의 「지금 교체」 버튼과 주기 작업(rotateDays일마다)이 쓴다.
 * 교체할 때마다 작업 기록(actions)에 남긴다. 주소 자리에는 「*」(함정 전체)를 적는다.
 * 같은 경로가 오래 노출되면 공격 도구가 그 경로를 피하도록 학습하거나 목록에 올릴 수 있어 바꿔 준다(설계상 기대, 실측 아님).
 */
public class TrapRotator {

    private static final Logger log = LoggerFactory.getLogger(TrapRotator.class);
    private final TrapRegistry registry;
    private final TrapStore store;
    private final AlertSink alerts;
    private final int rotateDays;
    private final int keepDays;
    private final InstantSource clock;

    public TrapRotator(TrapRegistry registry, TrapStore store, AlertSink alerts, int rotateDays, int keepDays, InstantSource clock) {
        this.registry = registry;
        this.store = store;
        this.alerts = alerts;
        this.rotateDays = rotateDays;
        this.keepDays = keepDays;
        this.clock = clock;
    }

    public int rotateDays() { return rotateDays; }
    public int keepDays() { return keepDays; }

    /** 다음 자동 교체 예정 시각. 자동 교체가 꺼져 있으면 null. */
    public Instant nextRotation() {
        if (rotateDays <= 0) return null;
        Instant newest = registry.newestActiveCreated();
        return newest == null ? null : newest.plus(Duration.ofDays(rotateDays));
    }

    public synchronized List<TrapRegistry.Rotation> rotate(String actor, String note) {
        Instant now = clock.instant();
        var result = registry.rotate(keepDays, now);
        String text = "함정 " + result.size() + "개 교체" + (note == null || note.isBlank() ? "" : " (" + note.strip() + ")");
        if (store != null) store.insertAction(now, actor, "*", "rotate", null, text);
        alerts.send("admin", "*", "관리자 함정 교체", java.util.Map.of("action", "rotate", "actor", actor, "count", result.size()));
        log.info("{}: {}", actor, text);
        return result;
    }

    /** 주기 작업에서 부른다. 가장 최근 함정이 rotateDays일보다 오래되었으면 교체한다. */
    public void rotateIfDue() {
        Instant next = nextRotation();
        if (next != null && !clock.instant().isBefore(next)) rotate("자동 교체", rotateDays + "일 주기");
    }
}
