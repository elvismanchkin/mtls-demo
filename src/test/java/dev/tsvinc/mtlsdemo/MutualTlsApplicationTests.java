package dev.tsvinc.mtlsdemo;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.TestcontainersConfiguration;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import reactor.netty.http.client.HttpClient;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class /*, TestSslConfiguration.class*/})
class MutualTlsApplicationTests {

    @Container
    static GenericContainer<?> vaultContainer = new GenericContainer<>(DockerImageName.parse("hashicorp/vault:1.15"))
            .withExposedPorts(8200)
            .withEnv("VAULT_DEV_ROOT_TOKEN_ID", "test-token")
            .withEnv("VAULT_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
            .withCommand("vault", "server", "-dev")
            .waitingFor(Wait.forLogMessage(".*Vault server started.*", 1));

    @LocalServerPort
    private int port;

    private static String clientKeystorePath;
    private static final String KEYSTORE_PASSWORD = "changeit";
    private static java.net.http.HttpClient httpClient;
    private static String vaultUrl;

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        vaultUrl = "http://localhost:" + vaultContainer.getMappedPort(8200);
        registry.add("spring.cloud.vault.uri", () -> vaultUrl);
        registry.add("spring.cloud.vault.token", () -> "test-token");
        registry.add("vault.certificate.path", () -> "secret/certificates");
        registry.add("server.ssl.key-store", () -> System.getProperty("java.io.tmpdir") + "/test-server-keystore.p12");
        registry.add(
                "server.ssl.trust-store", () -> System.getProperty("java.io.tmpdir") + "/test-server-truststore.p12");
        registry.add("server.ssl.key-store-password", () -> KEYSTORE_PASSWORD);
        registry.add("server.ssl.trust-store-password", () -> KEYSTORE_PASSWORD);
    }

    @BeforeAll
    static void setupCertificates() throws Exception {
        // Set vault URL using the mapped port
        vaultUrl = "http://localhost:" + vaultContainer.getMappedPort(8200);

        httpClient = java.net.http.HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();

        TimeUnit.SECONDS.sleep(2);

        enableKvSecretsEngine();

        generateAndStoreCertificates();
    }

    private static void enableKvSecretsEngine() throws Exception {
        HttpRequest checkRequest = HttpRequest.newBuilder()
                .uri(URI.create(vaultUrl + "/v1/sys/mounts"))
                .header("X-Vault-Token", "test-token")
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();

        HttpResponse<String> checkResponse = httpClient.send(checkRequest, HttpResponse.BodyHandlers.ofString());

        if (checkResponse.statusCode() == 200) {
            if (checkResponse.body().contains("\"secret/\"")) {
                System.out.println("KV v2 secrets engine already enabled");
                return;
            }
        }

        String enablePayload = "{\"type\":\"kv\",\"options\":{\"version\":\"1\"}}";
        HttpRequest enableRequest = HttpRequest.newBuilder()
                .uri(URI.create(vaultUrl + "/v1/sys/mounts/secret"))
                .header("X-Vault-Token", "test-token")
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(10))
                .PUT(HttpRequest.BodyPublishers.ofString(enablePayload))
                .build();

        HttpResponse<String> enableResponse = httpClient.send(enableRequest, HttpResponse.BodyHandlers.ofString());
        if (enableResponse.statusCode() != 204) {
            throw new RuntimeException(
                    "Failed to enable KV v2: " + enableResponse.statusCode() + " - " + enableResponse.body());
        }
        System.out.println("KV v2 secrets engine enabled");
    }

    private static void generateAndStoreCertificates() throws Exception {
        Map<String, CertificateGenerator.CertificateData> certificates =
                CertificateGenerator.generateMutualTlsCertificates();

        CertificateGenerator.CertificateData ca = certificates.get("ca");
        CertificateGenerator.CertificateData server = certificates.get("server");
        CertificateGenerator.CertificateData client = certificates.get("client");

        Map<String, Object> certData = Map.of(
                "ca_cert", ca.getCertificatePem(),
                "server_cert", server.getCertificatePem(),
                "server_key", server.getPrivateKeyPem());

        ObjectMapper mapper = new ObjectMapper();
        String payload = mapper.writeValueAsString(Map.of("data", certData));

        HttpRequest storeRequest = HttpRequest.newBuilder()
                .uri(URI.create(vaultUrl + "/v1/secret/data/certificates"))
                .header("X-Vault-Token", "test-token")
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofString(payload))
                .build();

        HttpResponse<String> storeResponse = httpClient.send(storeRequest, HttpResponse.BodyHandlers.ofString());
        if (storeResponse.statusCode() != 200 && storeResponse.statusCode() != 204) {
            throw new RuntimeException(
                    "Failed to store certificates: " + storeResponse.statusCode() + " - " + storeResponse.body());
        }

        System.out.println("Certificates stored in Vault successfully");

        clientKeystorePath = createClientKeystore(client.getCertificate(), client.getPrivateKey(), ca.getCertificate());
        createServerKeystores(server.getCertificate(), server.getPrivateKey(), ca.getCertificate());
    }

    private static String createClientKeystore(X509Certificate clientCert, PrivateKey clientKey, X509Certificate caCert)
            throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);

        Certificate[] certChain = {clientCert, caCert};
        keyStore.setKeyEntry("client", clientKey, KEYSTORE_PASSWORD.toCharArray(), certChain);

        keyStore.setCertificateEntry("ca", caCert);

        String keystorePath = System.getProperty("java.io.tmpdir") + "/client-test.p12";
        try (FileOutputStream fos = new FileOutputStream(keystorePath)) {
            keyStore.store(fos, KEYSTORE_PASSWORD.toCharArray());
        }

        System.out.println("Client keystore created at: " + keystorePath);
        return keystorePath;
    }

    private static void createServerKeystores(X509Certificate serverCert, PrivateKey serverKey, X509Certificate caCert)
            throws Exception {
        KeyStore serverKeyStore = KeyStore.getInstance("PKCS12");
        serverKeyStore.load(null, null);

        Certificate[] certChain = {serverCert, caCert}; // <-- FIX: Add caCert to the chain
        serverKeyStore.setKeyEntry("server", serverKey, KEYSTORE_PASSWORD.toCharArray(), certChain);

        String serverKeystorePath = System.getProperty("java.io.tmpdir") + "/test-server-keystore.p12";
        try (FileOutputStream fos = new FileOutputStream(serverKeystorePath)) {
            serverKeyStore.store(fos, KEYSTORE_PASSWORD.toCharArray());
        }

        KeyStore serverTrustStore = KeyStore.getInstance("PKCS12");
        serverTrustStore.load(null, null);
        serverTrustStore.setCertificateEntry("ca", caCert);

        String serverTruststorePath = System.getProperty("java.io.tmpdir") + "/test-server-truststore.p12";
        try (FileOutputStream fos = new FileOutputStream(serverTruststorePath)) {
            serverTrustStore.store(fos, KEYSTORE_PASSWORD.toCharArray());
        }

        System.out.println("Server keystore created at: " + serverKeystorePath);
        System.out.println("Server truststore created at: " + serverTruststorePath);
    }

    @Test
    void internalEndpointShouldBeAccessibleWithoutMTLS() {
        WebTestClient client = WebTestClient.bindToServer()
                .baseUrl("https://localhost:" + port)
                .clientConnector(new ReactorClientHttpConnector(
                        HttpClient.create().secure(sslSpec -> sslSpec.sslContext(createTrustAllSSLContext()))))
                .responseTimeout(Duration.ofSeconds(10))
                .build();

        client.get()
                .uri("/api/internal/health")
                .exchange()
                .expectStatus()
                .isOk()
                .expectBody()
                .jsonPath("$.status")
                .isEqualTo("UP")
                .jsonPath("$.type")
                .isEqualTo("internal");
    }

    @Test
    void externalEndpointShouldRequireMTLS() {
        WebTestClient client = WebTestClient.bindToServer()
                .baseUrl("https://localhost:" + port)
                .clientConnector(new ReactorClientHttpConnector(
                        HttpClient.create().secure(sslSpec -> sslSpec.sslContext(createTrustAllSSLContext()))))
                .responseTimeout(Duration.ofSeconds(10))
                .build();

        client.get().uri("/api/external/secure").exchange().expectStatus().is4xxClientError();
    }

    @Test
    void externalEndpointShouldWorkWithValidClientCertificate() throws Exception {
        SslContext sslContext = createSSLContextWithClientCert();

        WebTestClient client = WebTestClient.bindToServer()
                .baseUrl("https://localhost:" + port)
                .clientConnector(new ReactorClientHttpConnector(
                        HttpClient.create().secure(sslSpec -> sslSpec.sslContext(sslContext))))
                .responseTimeout(Duration.ofSeconds(10))
                .build();

        client.get()
                .uri("/api/external/secure")
                .exchange()
                .expectStatus()
                .isOk()
                .expectBody()
                .jsonPath("$.type")
                .isEqualTo("external-mtls")
                .jsonPath("$.client")
                .exists()
                .jsonPath("$.message")
                .exists();
    }

    @Test
    void externalDataEndpointShouldWorkWithValidClientCertificate() throws Exception {
        SslContext sslContext = createSSLContextWithClientCert();

        WebTestClient client = WebTestClient.bindToServer()
                .baseUrl("https://localhost:" + port)
                .clientConnector(new ReactorClientHttpConnector(
                        HttpClient.create().secure(sslSpec -> sslSpec.sslContext(sslContext))))
                .responseTimeout(Duration.ofSeconds(10))
                .build();

        client.get()
                .uri("/api/external/data")
                .exchange()
                .expectStatus()
                .isOk()
                .expectBody()
                .jsonPath("$.data")
                .isEqualTo("sensitive external data")
                .jsonPath("$.client")
                .exists();
    }

    private SslContext createTrustAllSSLContext() {
        try {
            return SslContextBuilder.forClient()
                    .trustManager(InsecureTrustManagerFactory.INSTANCE)
                    .build();
        } catch (Exception e) {
            throw new RuntimeException("Failed to create trust-all SSL context", e);
        }
    }

    private SslContext createSSLContextWithClientCert() throws Exception {
        KeyStore clientKeyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(clientKeystorePath)) {
            clientKeyStore.load(fis, KEYSTORE_PASSWORD.toCharArray());
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(clientKeyStore, KEYSTORE_PASSWORD.toCharArray());

        return SslContextBuilder.forClient()
                .keyManager(kmf)
                .trustManager(InsecureTrustManagerFactory.INSTANCE)
                .build();
    }
}
