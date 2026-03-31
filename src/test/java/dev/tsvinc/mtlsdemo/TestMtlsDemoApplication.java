package dev.tsvinc.mtlsdemo;

import org.springframework.boot.SpringApplication;
import org.testcontainers.utility.TestcontainersConfiguration;

public class TestMtlsDemoApplication {

    public static void main(String[] args) {
        SpringApplication.from(MtlsDemoApplication::main)
                .with(TestcontainersConfiguration.class)
                .run(args);
    }
}
