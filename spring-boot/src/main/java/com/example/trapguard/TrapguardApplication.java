package com.example.trapguard;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class TrapguardApplication {
    public static void main(String[] args) {
        SpringApplication.run(TrapguardApplication.class, args);
    }
}
