"""Easy HTTPS custom component for Home Assistant."""

import asyncio
import logging
import os
from dataclasses import dataclass
from typing import Dict, Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.components import persistent_notification
from homeassistant.helpers import config_validation as cv, issue_registry as ir
from homeassistant.helpers.typing import ConfigType
from homeassistant.helpers.network import get_url, NoURLAvailableError
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady, ServiceValidationError

from .const import (
    CONF_ROOT_PASSWORD,
    DEFAULT_SSL_DIR,
    DOMAIN,
    ISSUE_STEP_CA_NOT_RUNNING,
    SERVICE_RENEW_CERTIFICATES,
)
from .pki_store import PKIStore, RootPasswordError
from .step_ca import StepCAError, StepCAManager
from .http_view import RootCADownloadView, RootCAPEMDownloadView

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

PLATFORMS: list[Platform] = [Platform.SENSOR, Platform.BUTTON, Platform.SWITCH]


@dataclass
class EasyHTTPSRuntimeData:
    """Runtime data container for Easy HTTPS."""

    ssl_dir: str
    fullchain_path: str
    privkey_path: str
    cert_path: str
    root_cert_path: str
    step_mgr: StepCAManager


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up the Easy HTTPS component integration."""
    hass.data.setdefault(DOMAIN, {})
    return True


def get_ssl_dir(hass: HomeAssistant) -> str:
    """Return the first writable SSL directory: HA standard /ssl, else hass.config.path('ssl').

    Existence alone is not enough — /ssl is often present but mounted read-only,
    so each candidate is verified with an actual probe write. Blocking I/O: call
    from an executor. Raises OSError if no candidate is writable.
    """
    candidates = [DEFAULT_SSL_DIR, hass.config.path("ssl")]
    last_err: OSError | None = None
    for candidate in candidates:
        try:
            os.makedirs(candidate, exist_ok=True)
            probe_path = os.path.join(candidate, ".easy_https_write_probe")
            with open(probe_path, "wb") as probe:
                probe.write(b"probe")
            os.remove(probe_path)
            return candidate
        except OSError as err:
            _LOGGER.debug("SSL directory %s is not writable: %s", candidate, err)
            last_err = err
    raise OSError(f"No writable SSL directory found (tried {', '.join(candidates)}): {last_err}")


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Easy HTTPS from a config entry."""
    config_data = {**entry.data, **entry.options}
    root_password = config_data.get(CONF_ROOT_PASSWORD)
    ha_ips = config_data.get("ha_ips", [])
    enable_step_ca = config_data.get("enable_step_ca", False)
    additional_domains = config_data.get("additional_domains", [])

    # Storage paths
    storage_dir = hass.config.path(".storage", "easy_https")

    try:
        ssl_dir = await hass.async_add_executor_job(get_ssl_dir, hass)
    except OSError as err:
        raise ConfigEntryNotReady(f"Cannot prepare SSL storage directories: {err}") from err

    store = PKIStore(
        storage_dir, ssl_dir, legacy_ssl_dirs=[DEFAULT_SSL_DIR, hass.config.path("ssl")]
    )

    try:
        published = await hass.async_add_executor_job(
            store.issue, root_password, ha_ips, additional_domains
        )
    except RootPasswordError as err:
        raise ConfigEntryAuthFailed(str(err)) from err
    except Exception as err:
        raise ConfigEntryNotReady(f"Failed to generate PKI certificates: {err}") from err

    if CONF_ROOT_PASSWORD in entry.data:
        if not await hass.async_add_executor_job(store.password_unlocks_root, root_password):
            _LOGGER.warning(
                "The password entered does not unlock the existing Root CA key; "
                "the password that key was created with still applies"
            )
        # The password is only needed while the Root CA signs. Storing it next to the
        # key it encrypts would defeat the encryption.
        hass.config_entries.async_update_entry(
            entry,
            data={key: value for key, value in entry.data.items() if key != CONF_ROOT_PASSWORD},
        )

    # Register HTTP views for direct 1-click Root CA download.
    # Views survive entry reloads and cannot be unregistered, so register only once.
    views_registered_key = f"{DOMAIN}_views_registered"
    if not hass.data.get(views_registered_key):
        hass.http.register_view(RootCADownloadView(store.root_cert_path))
        hass.http.register_view(RootCAPEMDownloadView(store.root_cert_path))
        hass.data[views_registered_key] = True

    # Send HA Persistent Notification
    try:
        base_url = get_url(hass, prefer_external=False)
    except NoURLAvailableError:
        primary_ip = ha_ips[0] if ha_ips else "YOUR_HA_IP"
        base_url = f"http://{primary_ip}:8123"
    download_url = f"{base_url}/api/easy_https/root_ca.crt"

    notification_msg = (
        f"🔒 **Easy HTTPS Setup Complete!**\n\n"
        f"1. **Trust Root Certificate**: [Click to Download Root CA]({download_url}) "
        f"and install it on your iOS, Android, or PC/Mac to trust Home Assistant HTTPS without warnings.\n\n"
        f"2. **Enable HTTPS in Home Assistant**: Add the following to your `configuration.yaml`:\n"
        f"```yaml\n"
        f"http:\n"
        f"  ssl_certificate: {published.fullchain}\n"
        f"  ssl_key: {published.privkey}\n"
        f"```\n\n"
        f"3. **Allowed Access Hosts/IPs**: Certificate is valid for `homeassistant`, `homeassistant.local`, `127.0.0.1`, and `{', '.join(ha_ips)}`.\n\n"
        f"4. **Keep your Root CA password safe**: Easy HTTPS does not store it and cannot recover it. "
        f"You will be asked for it if the Root CA has to sign again."
    )

    persistent_notification.async_create(
        hass,
        notification_msg,
        title="Easy HTTPS Setup Complete",
        notification_id="easy_https_setup",
    )

    # step-ca setup
    step_ca_dir = os.path.join(storage_dir, "step_ca")
    step_mgr = StepCAManager(
        config_dir=step_ca_dir, extra_names=[*ha_ips, *additional_domains]
    )
    ir.async_delete_issue(hass, DOMAIN, ISSUE_STEP_CA_NOT_RUNNING)

    if enable_step_ca:
        config_path = await hass.async_add_executor_job(
            step_mgr.prepare_config,
            store.sec_inter_cert_path,
            store.sec_inter_key_path,
            store.root_cert_path,
        )
        try:
            await step_mgr.async_start(config_path)
        except StepCAError as err:
            # Home Assistant's own certificates do not depend on step-ca, so carry on
            _LOGGER.error("Could not start step-ca: %s", err)
            ir.async_create_issue(
                hass,
                DOMAIN,
                ISSUE_STEP_CA_NOT_RUNNING,
                is_fixable=False,
                severity=ir.IssueSeverity.ERROR,
                translation_key=ISSUE_STEP_CA_NOT_RUNNING,
                translation_placeholders={"error": str(err)},
            )

    runtime_data = EasyHTTPSRuntimeData(
        ssl_dir=ssl_dir,
        fullchain_path=published.fullchain,
        privkey_path=published.privkey,
        cert_path=published.cert,
        root_cert_path=store.root_cert_path,
        step_mgr=step_mgr,
    )
    entry.runtime_data = runtime_data
    hass.data[DOMAIN][entry.entry_id] = runtime_data

    # Register platforms
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Idempotent service registration
    if not hass.services.has_service(DOMAIN, SERVICE_RENEW_CERTIFICATES):
        async def async_renew_certificates(call: ServiceCall) -> None:
            """Service to manually renew leaf certificates."""
            try:
                await hass.async_add_executor_job(store.issue, None, ha_ips, additional_domains)
                _LOGGER.info("Easy HTTPS certificates successfully renewed.")
            except Exception as err:
                raise ServiceValidationError(f"Certificate renewal failed: {err}") from err

            persistent_notification.async_create(
                hass,
                "Certificates renewed. Restart Home Assistant so the web server "
                "picks up the new certificate.",
                title="Easy HTTPS Certificates Renewed",
                notification_id="easy_https_renewed",
            )

        hass.services.async_register(DOMAIN, SERVICE_RENEW_CERTIFICATES, async_renew_certificates)

    entry.async_on_unload(entry.add_update_listener(async_update_options))
    return True


async def async_update_options(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Handle options update."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        runtime_data: EasyHTTPSRuntimeData = getattr(entry, "runtime_data", None) or hass.data[DOMAIN].get(entry.entry_id)
        if runtime_data and runtime_data.step_mgr:
            await runtime_data.step_mgr.async_stop()

        hass.data[DOMAIN].pop(entry.entry_id, None)

        # Unregister service if last entry unloaded
        if not hass.data[DOMAIN] and hass.services.has_service(DOMAIN, SERVICE_RENEW_CERTIFICATES):
            hass.services.async_remove(DOMAIN, SERVICE_RENEW_CERTIFICATES)

    return unload_ok
