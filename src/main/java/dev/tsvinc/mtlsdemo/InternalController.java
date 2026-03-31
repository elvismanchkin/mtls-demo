package dev.tsvinc.mtlsdemo;

import java.time.LocalDateTime;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/internal")
public class InternalController {

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of(
                "status", "UP",
                "timestamp", LocalDateTime.now(),
                "type", "internal");
    }

    @GetMapping("/info")
    public Map<String, String> info() {
        return Map.of(
                "service", "internal-service",
                "version", "1.0.0",
                "description", "Internal endpoint - no mTLS required");
    }
}
