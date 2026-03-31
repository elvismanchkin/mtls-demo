package dev.tsvinc.mtlsdemo;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class MtlsDemoApplication {

    public static void main(String[] args) {
        SpringApplication.run(MtlsDemoApplication.class, args);
    }

    @Bean
    CommandLineRunner initCertificates(CertificateService certificateService) {
        return args -> certificateService.initializeCertificates();
    }
}
