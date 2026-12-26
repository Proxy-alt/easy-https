# Easy HTTPS - HACS Integration for Home Assistant

Easy HTTPS is a custom component for Home Assistant that simplifies managing local SSL/TLS certificates and private PKI.

## Features

- **Encrypted Root CA**: Interactively prompts for a root password during setup to encrypt the Root CA private key with AES-256 (PKCS#8).
- **Two-Tier Intermediate Authority**:
  - **HA Intermediate CA**: Signs Home Assistant's TLS leaf certificates.
  - **Secondary Intermediate CA**: Used for local applications and step-ca.
- **Leaf Certificate Management**: Automatically signs leaf certificates with SANs for `homeassistant.local`, `homeassistant`, `127.0.0.1`, and any user-configured local IP addresses or domains.
- **Optional step-ca Server**: Configures and runs [step-ca](https://smallstep.com/docs/step-ca/) with an ACME provisioner, so other local applications can request certificates. You have to install `step-ca` yourself; see [step-ca](#step-ca).

## Installation via HACS

1. In Home Assistant, open **HACS** > **Integrations**.
2. Click the three dots in the upper right corner and select **Custom repositories**.
3. Add `https://github.com/Proxy-alt/easy-https` and select category **Integration**.
4. Click **Install**.
5. Restart Home Assistant.

## Configuration

1. Go to **Settings** > **Devices & Services** > **Add Integration**.
2. Search for **Easy HTTPS**.
3. Complete the Config Flow:
   - Enter a secure password for Root CA encryption.
   - Enter your Home Assistant IP address(es) (e.g. `192.168.1.100, 10.0.0.5`).
   - (Optional) Enable the `step-ca` server, if `step-ca` is installed.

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

## step-ca

Easy HTTPS does not include `step-ca`. The `step-ca` program has to be on the `PATH` of the environment Home Assistant itself runs in. Home Assistant OS and the official container do not provide it, so this option is mainly for installations where you control that environment.

While it runs, ACME clients can use `https://<Home Assistant IP>:8443/acme/acme/directory`. They have to trust the root certificate first. If `step-ca` cannot be started, Home Assistant shows a repair issue with the reason; its own certificates are not affected.

## Known Limitations

- The Home Assistant certificate is valid for 397 days. A new one is issued each time Home Assistant starts, the integration reloads, or you press **Renew Certificates**. There is no renewal schedule, and Home Assistant only picks up a new certificate when it restarts.
- The intermediate certificates are valid for 5 years and the root for 10. They are not renewed automatically.
- The Root CA is not restricted to local names. A device that trusts it accepts any certificate signed by its intermediates, which is why access to `.storage` matters.

## Troubleshooting

- **Browser still warns**: install the root certificate from `/api/easy_https/root_ca.crt` on that device and mark it as trusted. On iOS, also turn it on under **Settings** > **General** > **About** > **Certificate Trust Settings**.
- **Name or IP mismatch**: add the address you use in the integration's options, then restart Home Assistant.
- **"step-ca is not running"**: the repair issue shows the error. See [step-ca](#step-ca).

## Removal

1. Remove `ssl_certificate` and `ssl_key` from `configuration.yaml` if they point to Easy HTTPS files. Home Assistant's web server needs those files as long as they are configured.
2. Go to **Settings** > **Devices & Services** > **Easy HTTPS** and delete the entry, then remove Easy HTTPS in HACS and restart Home Assistant.
3. Delete `.storage/easy_https` and the Easy HTTPS `.pem` files in `/ssl`. This destroys the Root CA for good.
4. Remove "Easy HTTPS Root CA" from the trusted certificates on every device.

## Development

Tests need Python 3.14 or later:

```bash
pip install -r requirements_test.txt
pytest
```

## License

[MIT](LICENSE)
