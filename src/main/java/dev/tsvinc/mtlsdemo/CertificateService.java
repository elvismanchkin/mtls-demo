package dev.tsvinc.mtlsdemo;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Map;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.vault.core.VaultKeyValueOperations;
import org.springframework.vault.core.VaultKeyValueOperationsSupport;
import org.springframework.vault.core.VaultTemplate;
import org.springframework.vault.support.VaultResponse;

import jakarta.annotation.PostConstruct;
import lombok.Getter;

@Service
public class CertificateService {

    private final VaultTemplate vaultTemplate;
    private final String vaultPath;
    private final String keystorePassword;
    private Path tempDir;

    @Getter
    private Path keystorePath;

    @Getter
    private Path truststorePath;

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public CertificateService(
            VaultTemplate vaultTemplate,
            @Value("${vault.certificate.path:secret/certificates}") String vaultPath,
            @Value("${ssl.keystore.password:changeit}") String keystorePassword) {
        this.vaultTemplate = vaultTemplate;
        this.vaultPath = vaultPath;
        this.keystorePassword = keystorePassword;
    }

    @PostConstruct
    public void initializeCertificates() throws Exception {
        createTempDirectory();

        Map<String, Object> certificates = fetchCertificatesFromVault();

        generateKeystore(certificates);
        generateTruststore(certificates);

        configureSSLContext();

        System.setProperty("server.ssl.key-store", keystorePath.toString());
        System.setProperty("server.ssl.trust-store", truststorePath.toString());
        System.setProperty("server.ssl.key-store-password", keystorePassword);
        System.setProperty("server.ssl.trust-store-password", keystorePassword);
    }

    private void createTempDirectory() throws IOException {
        tempDir = Files.createTempDirectory("mtls-certs");
        keystorePath = tempDir.resolve("server-keystore.p12");
        truststorePath = tempDir.resolve("server-truststore.p12");

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                Files.deleteIfExists(keystorePath);
                Files.deleteIfExists(truststorePath);
                Files.deleteIfExists(tempDir);
            } catch (IOException e) {
                System.err.println("Failed to cleanup temp certificates: " + e.getMessage());
            }
        }));
    }

    private Map<String, Object> fetchCertificatesFromVault() {
        try {
            String[] parts = this.vaultPath.split("/", 2);
            if (parts.length < 2) {
                throw new IllegalArgumentException(
                        "Invalid vault path format. Expected 'mount/path', but got: " + this.vaultPath);
            }
            String mount = parts[0];
            String path = parts[1];

            VaultKeyValueOperations secretOps =
                    vaultTemplate.opsForKeyValue(mount, VaultKeyValueOperationsSupport.KeyValueBackend.KV_2);
            VaultResponse response = secretOps.get(path);

            if (response == null || response.getData() == null) {
                throw new RuntimeException("No certificate data found at path: " + this.vaultPath);
            }

            Map<String, Object> data = response.getData();
            System.out.println("Retrieved certificate data from " + this.vaultPath);

            return data;
        } catch (Exception e) {
            throw new RuntimeException("Failed to fetch certificates from Vault at path: " + this.vaultPath, e);
        }
    }

    private void generateKeystore(Map<String, Object> certificates) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);

        String serverCertPem = (String) certificates.get("server_cert");
        String serverKeyPem = (String) certificates.get("server_key");

        if (serverCertPem == null || serverKeyPem == null) {
            throw new IllegalStateException("Missing required certificate data: server_cert or server_key");
        }

        X509Certificate serverCert = parseCertificate(serverCertPem);
        PrivateKey serverKey = parsePrivateKey(serverKeyPem);

        Certificate[] certChain = {serverCert};
        keyStore.setKeyEntry("server", serverKey, keystorePassword.toCharArray(), certChain);

        try (FileOutputStream fos = new FileOutputStream(keystorePath.toFile())) {
            keyStore.store(fos, keystorePassword.toCharArray());
        }
    }

    private void generateTruststore(Map<String, Object> certificates) throws Exception {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, null);

        String caCertPem = (String) certificates.get("ca_cert");
        X509Certificate caCert = parseCertificate(caCertPem);

        trustStore.setCertificateEntry("ca", caCert);

        try (FileOutputStream fos = new FileOutputStream(truststorePath.toFile())) {
            trustStore.store(fos, keystorePassword.toCharArray());
        }
    }

    private X509Certificate parseCertificate(String certPem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (ByteArrayInputStream bais = new ByteArrayInputStream(certPem.getBytes())) {
            return (X509Certificate) cf.generateCertificate(bais);
        }
    }

    private PrivateKey parsePrivateKey(String keyPem) throws Exception {
        try (StringReader reader = new StringReader(keyPem);
                PEMParser pemParser = new PEMParser(reader)) {

            Object object = pemParser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider("BC");

            if (object instanceof org.bouncycastle.openssl.PEMKeyPair) {
                return converter.getPrivateKey(((org.bouncycastle.openssl.PEMKeyPair) object).getPrivateKeyInfo());
            } else if (object instanceof org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo) {
                throw new IllegalArgumentException("Encrypted private keys not supported");
            } else {
                return converter.getPrivateKey((org.bouncycastle.asn1.pkcs.PrivateKeyInfo) object);
            }
        }
    }

    private void configureSSLContext() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(keystorePath.toFile())) {
            keyStore.load(fis, keystorePassword.toCharArray());
        }

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(truststorePath.toFile())) {
            trustStore.load(fis, keystorePassword.toCharArray());
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, keystorePassword.toCharArray());

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        SSLContext.setDefault(sslContext);
    }
}
