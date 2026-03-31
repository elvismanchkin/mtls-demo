package dev.tsvinc.mtlsdemo;

import java.security.Principal;
import java.time.LocalDateTime;
import java.util.Map;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/external")
public class ExternalController {

    @GetMapping("/secure")
    public Map<String, Object> secure(Authentication authentication, Principal principal) {
        return Map.of(
                "message",
                "Secure external endpoint accessed successfully",
                "client",
                authentication.getName(),
                "timestamp",
                LocalDateTime.now(),
                "type",
                "external-mtls");
    }

    @GetMapping("/data")
    public Map<String, Object> data(Authentication authentication) {
        return Map.of(
                "data", "sensitive external data",
                "client", authentication.getName(),
                "timestamp", LocalDateTime.now());
    }
}
