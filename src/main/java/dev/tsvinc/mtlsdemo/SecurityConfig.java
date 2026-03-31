package dev.tsvinc.mtlsdemo;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;

import reactor.core.publisher.Mono;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Bean
    @Order(1)
    public SecurityWebFilterChain externalSecurityFilterChain(ServerHttpSecurity http) {
        return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/external/**"))
                .x509(x509 -> x509.principalExtractor(cert -> {
                            String dn = cert.getSubjectX500Principal().getName();
                            return extractCN(dn);
                        })
                        .authenticationManager(
                                auth -> Mono.just(org.springframework.security.authentication
                                        .UsernamePasswordAuthenticationToken.authenticated(
                                        auth.getName(),
                                        "",
                                        java.util.List.of(
                                                new org.springframework.security.core.authority.SimpleGrantedAuthority(
                                                        "ROLE_CLIENT"))))))
                .authorizeExchange(auth -> auth.pathMatchers("/api/external/**")
                        .hasRole("CLIENT")
                        .anyExchange()
                        .denyAll())
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable) // <-- Add this line
                .build();
    }

    @Bean
    @Order(2)
    public SecurityWebFilterChain internalSecurityFilterChain(ServerHttpSecurity http) {
        return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/internal/**", "/actuator/**"))
                .authorizeExchange(auth -> auth.pathMatchers("/api/internal/**", "/actuator/**")
                        .permitAll()
                        .anyExchange()
                        .denyAll())
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .build();
    }

    private String extractCN(String dn) {
        if (dn != null && dn.contains("CN=")) {
            String cn = dn.substring(dn.indexOf("CN=") + 3);
            return cn.contains(",") ? cn.substring(0, cn.indexOf(',')) : cn;
        }
        return dn;
    }
}
