# Easy HTTPS - HACS Integration for Home Assistant

Easy HTTPS is a custom component for Home Assistant that simplifies managing local SSL/TLS certificates and private PKI.

## Features

- **Encrypted Root CA**: Interactively prompts for a root password during setup to encrypt the Root CA private key with AES-256 (PKCS#8).
- **Two-Tier Intermediate Authority**:
  - **HA Intermediate CA**: Signs Home Assistant's TLS leaf certificates.
  - **Secondary Intermediate CA**: Used for local applications and step-ca provisioners.
- **Leaf Certificate Management**: Automatically signs leaf certificates with SANs for `homeassistant.local`, `homeassistant`, `127.0.0.1`, and any user-configured local IP addresses or domains.
- **Optional step-ca Server**: Automatically configures and manages a local `step-ca` daemon supporting ACME and ED25519 JWK provisioners so other local applications can request certificates easily.

## Installation via HACS

1. In Home Assistant, open **HACS** > **Integrations**.
2. Click the three dots in the upper right corner and select **Custom repositories**.
3. Add the repository URL and select category **Integration**.
4. Click **Install**.
5. Restart Home Assistant.

## Configuration

1. Go to **Settings** > **Devices & Services** > **Add Integration**.
2. Search for **Easy HTTPS**.
3. Complete the Config Flow:
   - Enter a secure password for Root CA encryption.
   - Enter your Home Assistant IP address(es) (e.g. `192.168.1.100, 10.0.0.5`).
   - (Optional) Enable the `step-ca` server for external app certificate issuance.

## Security & Key Encryption Architecture

- **Root CA Private Key (`root_ca_key.pem`)**: **Encrypted with AES-256 (PKCS#8)** using the password you choose during setup. The password is removed from the configuration entry once setup has used it, so **keep it somewhere safe: it cannot be recovered**. Home Assistant asks for it again only if the Root CA has to sign another certificate. Home Assistant backups made with earlier versions may still contain the password.
- **Intermediate CA Private Keys**: **Unencrypted**, so that certificates can be renewed unattended. Anyone who can read Home Assistant's `.storage` directory, or an unencrypted backup of it, can issue certificates your devices will trust.
- **HA Leaf Certificate Private Key (`privkey.pem`)**: **Unencrypted by design**. Web servers and Home Assistant's `http` component require a passphraseless leaf key to load the TLS socket context (`ssl_context.load_cert_chain`) automatically upon system reboot without requiring manual passphrase entry.

All private keys are readable only by the user Home Assistant runs as.

To start over with a new Root CA, delete `.storage/easy_https` and reload the integration. Every device then has to trust the new root certificate.

## Certificate Paths

The integration automatically outputs certificates into Home Assistant's standard SSL directory:

- `/ssl/fullchain.pem`
- `/ssl/privkey.pem`
- `/ssl/cert.pem`
- `/ssl/root_ca.pem`

If `/ssl` already holds certificates from something else, such as Let's Encrypt, they are left untouched and Easy HTTPS uses `easy_https_fullchain.pem`, `easy_https_privkey.pem` and so on instead. The setup notification shows the exact paths to use.

You can configure Home Assistant's `configuration.yaml` to point to these certificates:

```yaml
http:
  ssl_certificate: /ssl/fullchain.pem
  ssl_key: /ssl/privkey.pem
```

## Development

Tests need Python 3.14 or later:

```bash
pip install -r requirements_test.txt
pytest
```
