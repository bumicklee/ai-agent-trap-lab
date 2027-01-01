package com.example.trapguard;

import java.nio.file.Path;
import java.time.Duration;
import java.time.InstantSource;
import java.util.Set;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

@Configuration
@EnableScheduling
public class GuardConfig {

    @Bean
    TrapRegistry trapRegistry(GuardProperties p) {
        return new TrapRegistry(Path.of(p.registry()));
    }

    @Bean(destroyMethod = "close")
    TrapStore trapStore(GuardProperties p) {
        return new TrapStore(p.db());
    }

    @Bean
    AlertSink alertSink(GuardProperties p, TrapStore store) {
        return new AlertSink(Path.of(p.alerts()), store);
    }

    @Bean
    Guard guard(TrapRegistry registry, AlertSink alerts, TrapStore store, GuardProperties p) {
        return new Guard(registry, alerts, p.blockEnabled(), p.blockAfter(),
                Duration.ofSeconds(p.blockTtlSeconds()), Duration.ofSeconds(p.watchTtlSeconds()),
                InstantSource.system(), Set.copyOf(p.ignoreIps()), store);
    }

    @Bean
    BlocklistExporter blocklistExporter(Guard guard, GuardProperties p) {
        return new BlocklistExporter(guard, p.wafIpSetName(), p.exportDir());
    }

    @Bean
    AdminAuth adminAuth(GuardProperties p) {
        return new AdminAuth(p.adminPassword());
    }

    @Bean
    TrapRotator trapRotator(TrapRegistry registry, TrapStore store, AlertSink alerts, GuardProperties p) {
        return new TrapRotator(registry, store, alerts, p.rotateDays(), p.retiredKeepDays(), InstantSource.system());
    }

    /** 자동 교체가 켜져 있으면 10분마다 교체할 때가 되었는지 본다. */
    @Bean
    RotateJob rotateJob(TrapRotator rotator) {
        return new RotateJob(rotator);
    }

    static class RotateJob {
        private final TrapRotator rotator;

        RotateJob(TrapRotator rotator) {
            this.rotator = rotator;
        }

        @Scheduled(fixedDelay = 600_000, initialDelay = 5_000)
        void run() {
            rotator.rotateIfDue();
        }
    }

    /** 차단이 시간으로 풀리는 경우까지 잡도록 5초마다 차단 목록 파일을 확인한다(바뀐 경우에만 쓴다). */
    @Bean
    ExportJob exportJob(BlocklistExporter exporter) {
        return new ExportJob(exporter);
    }

    static class ExportJob {
        private final BlocklistExporter exporter;

        ExportJob(BlocklistExporter exporter) {
            this.exporter = exporter;
        }

        @Scheduled(fixedDelay = 5000, initialDelay = 1000)
        void run() {
            exporter.refresh();
        }
    }

    @Bean
    FilterRegistrationBean<AdminFilter> adminFilter(AdminAuth auth) {
        var bean = new FilterRegistrationBean<>(new AdminFilter(auth));
        bean.setOrder(Ordered.HIGHEST_PRECEDENCE + 5);
        return bean;
    }

    @Bean
    FilterRegistrationBean<TrapGuardFilter> trapGuardFilter(Guard guard, TrapRegistry registry, GuardProperties p) {
        var bean = new FilterRegistrationBean<>(new TrapGuardFilter(guard, registry, p.clientIpHeader()));
        bean.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return bean;
    }
}
