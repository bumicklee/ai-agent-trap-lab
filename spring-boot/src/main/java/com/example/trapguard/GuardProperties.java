package com.example.trapguard;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** application.properties의 trapguard.* 설정. 차단은 기본으로 꺼 둔다(1단계: 감시와 알림만). */
@ConfigurationProperties("trapguard")
public record GuardProperties(
        @DefaultValue("../shared/traps.example.json") String registry,
        @DefaultValue("alerts.jsonl") String alerts,
        @DefaultValue("false") boolean blockEnabled,
        @DefaultValue("2") int blockAfter,
        @DefaultValue("3600") long blockTtlSeconds,
        @DefaultValue("86400") long watchTtlSeconds,
        @DefaultValue({}) List<String> ignoreIps,
        // 관리 화면과 기록 저장
        @DefaultValue("trapguard.db") String db,
        @DefaultValue("") String adminPassword,
        @DefaultValue("") String clientIpHeader,
        @DefaultValue("") String exportDir,
        @DefaultValue("ai-trap-blocked") String wafIpSetName,
        // 함정 자동 교체. 0이면 끈다(관리 화면에서 직접 교체만).
        @DefaultValue("0") int rotateDays,
        @DefaultValue("30") int retiredKeepDays) {
}
