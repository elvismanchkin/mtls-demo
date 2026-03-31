package dev.tsvinc.mtlsdemo;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.vault.authentication.AppRoleAuthentication;
import org.springframework.vault.authentication.AppRoleAuthenticationOptions;
import org.springframework.vault.authentication.TokenAuthentication;
import org.springframework.vault.client.VaultEndpoint;
import org.springframework.vault.core.VaultKeyValueOperationsSupport.KeyValueBackend;
import org.springframework.vault.core.VaultTemplate;

@Configuration
public class VaultConfig {

    @Bean
    @Profile("test")
    public VaultTemplate vaultTemplateToken(
            @Value("${spring.cloud.vault.uri:http://localhost:8200}") String vaultUri,
            @Value("${spring.cloud.vault.token}") String token) {
        VaultEndpoint vaultEndpoint = VaultEndpoint.from(java.net.URI.create(vaultUri));
        VaultTemplate template = new VaultTemplate(vaultEndpoint, new TokenAuthentication(token));

        template.opsForKeyValue("secret", KeyValueBackend.KV_2);
        return template;
    }

    @Bean
    @Profile("!test")
    public VaultTemplate vaultTemplateAppRole(
            @Value("${spring.cloud.vault.uri:http://localhost:8200}") String vaultUri,
            @Value("${vault.approle.role-id}") String roleId,
            @Value("${vault.approle.secret-id}") String secretId) {
        VaultEndpoint vaultEndpoint = VaultEndpoint.from(java.net.URI.create(vaultUri));

        AppRoleAuthenticationOptions options = AppRoleAuthenticationOptions.builder()
                .roleId(AppRoleAuthenticationOptions.RoleId.provided(roleId))
                .secretId(AppRoleAuthenticationOptions.SecretId.provided(secretId))
                .build();

        VaultTemplate template = new VaultTemplate(
                vaultEndpoint, new AppRoleAuthentication(options, new org.springframework.web.client.RestTemplate()));

        template.opsForKeyValue("secret", KeyValueBackend.KV_2);

        return template;
    }
}
