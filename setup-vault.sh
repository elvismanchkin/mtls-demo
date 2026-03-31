#!/bin/bash

# Start Vault dev server
vault server -dev -dev-root-token-id="root" &

sleep 5

export VAULT_ADDR='http://127.0.0.1:8200'
export VAULT_TOKEN="root"

# Generate test certificates
openssl genrsa -out ca-key.pem 4096
openssl req -new -x509 -days 365 -key ca-key.pem -out ca-cert.pem \
    -subj "/CN=Test CA/O=Test Organization/C=US"

openssl genrsa -out server-key.pem 4096
openssl req -new -key server-key.pem -out server-csr.pem \
    -subj "/CN=localhost/O=Test Server/C=US"
openssl x509 -req -days 365 -in server-csr.pem -CA ca-cert.pem \
    -CAkey ca-key.pem -CAcreateserial -out server-cert.pem

# Store certificates in Vault
vault kv put secret/certificates \
    ca_cert="$(cat ca-cert.pem)" \
    server_cert="$(cat server-cert.pem)" \
    server_key="$(cat server-key.pem)"

echo "Vault setup complete. Use VAULT_TOKEN=root"