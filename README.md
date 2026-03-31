# Spring Boot mTLS & HashiCorp Vault Demo

A secure demonstration of Mutual TLS (mTLS) implementation using Spring WebFlux and HashiCorp Vault for automated certificate management.

## Overview
This project demonstrates how to implement a zero-trust architecture by enforcing Mutual TLS between services. It features automated certificate generation and rotation on startup, leveraging HashiCorp Vault's PKI secrets engine. The application uses a reactive Spring WebFlux stack to handle secure communications efficiently.

## Technology Stack
- **Language:** Java 21
- **Framework:** Spring Boot 3.5.0
- **Build Tool:** Maven
- **Security:** Spring Security (mTLS), HashiCorp Vault, Bouncy Castle
- **Reactive Engine:** Spring WebFlux / Project Reactor

## Key Features
- **Mutual TLS Enforcement:** Both client and server must provide valid certificates to establish a connection.
- **Vault Integration:** Uses HashiCorp Vault to dynamically issue and manage SSL certificates.
- **Auto-Provisioning:** Certificates are automatically generated in a temporary directory on application startup.
- **Security Lifecycle:** Temporary certificate files are securely cleaned up during application shutdown.
- **Bouncy Castle Support:** Utilizes Bouncy Castle for advanced cryptographic operations and keystore management.

## How to Build and Run

### Prerequisites
- Java 21 JDK
- Maven 3.8+
- HashiCorp Vault (running locally or accessible via network)

### 1. Setup Vault
Configure and initialize your Vault instance using the provided script:
```bash
./setup-vault.sh
```

### 2. Configure Environment
Set the required environment variables:
```bash
export VAULT_URI=http://localhost:8200
export VAULT_TOKEN=root
export VAULT_CERT_PATH=secret/certificates
export SSL_KEYSTORE_PASSWORD=changeit
```

### 3. Build and Run
```bash
mvn clean package
mvn spring-boot:run
```

## Documentation & References
- [Spring Boot SSL Documentation](https://docs.spring.io/spring-boot/docs/current/reference/html/features.html#features.ssl)
- [HashiCorp Vault PKI Secrets Engine](https://developer.hashicorp.com/vault/docs/secrets/pki)
