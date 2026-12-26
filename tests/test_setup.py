"""Setup tests against a real Home Assistant core instance."""

from unittest.mock import patch

import pytest
from homeassistant.config_entries import ConfigEntryState
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry

import custom_components.easy_https as easy_https

PASSWORD = "SuperSecretPassword123!"


@pytest.fixture
def entry(hass, enable_custom_integrations, tmp_path):
    hass.config.config_dir = str(tmp_path / "config")
    entry = MockConfigEntry(
        domain="easy_https",
        title="Easy HTTPS",
        data={
            "root_password": PASSWORD,
            "ha_ips": ["192.168.1.100"],
            "enable_step_ca": False,
            "additional_domains": [],
        },
    )
    entry.add_to_hass(hass)
    with patch.object(easy_https, "DEFAULT_SSL_DIR", str(tmp_path / "ssl")):
        yield entry


async def test_password_is_dropped_and_reload_and_renewal_still_work(hass, entry, tmp_path):
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert "root_password" not in entry.data
    assert entry.data["ha_ips"] == ["192.168.1.100"]

    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED

    cert = tmp_path / "ssl" / "cert.pem"
    before = cert.read_bytes()
    await hass.services.async_call("easy_https", "renew_certificates", blocking=True)
    assert cert.read_bytes() != before


async def test_root_certificate_can_be_downloaded_without_login(
    hass, entry, tmp_path, hass_client_no_auth
):
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    client = await hass_client_no_auth()
    root = (tmp_path / "ssl" / "root_ca.pem").read_bytes()
    for name in ("root_ca.crt", "root_ca.pem"):
        response = await client.get(f"/api/easy_https/{name}")
        assert response.status == 200
        assert await response.read() == root


async def _break_chain_and_start_reauth(hass, entry, tmp_path):
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    (tmp_path / "config/.storage/easy_https/ha_intermediate.pem").unlink()
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    (flow,) = hass.config_entries.flow.async_progress()
    assert flow["step_id"] == "reauth_confirm"
    return flow


async def test_reauth_unlocks_root(hass, entry, tmp_path):
    flow = await _break_chain_and_start_reauth(hass, entry, tmp_path)

    result = await hass.config_entries.flow.async_configure(
        flow["flow_id"], {"root_password": "wrong-password"}
    )
    assert result["errors"] == {"root_password": "wrong_password"}

    result = await hass.config_entries.flow.async_configure(
        flow["flow_id"], {"root_password": PASSWORD}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert entry.state is ConfigEntryState.LOADED
    assert "root_password" not in entry.data


async def test_reauth_accepts_new_password_when_starting_over(hass, entry, tmp_path):
    flow = await _break_chain_and_start_reauth(hass, entry, tmp_path)
    for path in (tmp_path / "config/.storage/easy_https").glob("*.pem"):
        path.unlink()

    result = await hass.config_entries.flow.async_configure(
        flow["flow_id"], {"root_password": "short"}
    )
    assert result["errors"] == {"root_password": "invalid_password"}
    await hass.config_entries.flow.async_configure(
        flow["flow_id"], {"root_password": "ABrandNewPassword"}
    )
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED


async def test_missing_step_ca_is_reported_and_does_not_block_setup(hass, entry, tmp_path):
    hass.config_entries.async_update_entry(entry, data={**entry.data, "enable_step_ca": True})
    issues = ir.async_get(hass)
    with patch("custom_components.easy_https.step_ca.shutil.which", return_value=None):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        assert entry.state is ConfigEntryState.LOADED
        assert (tmp_path / "ssl" / "fullchain.pem").exists()
        assert issues.async_get_issue("easy_https", "step_ca_not_running")
        (switch,) = hass.states.async_all("switch")
        assert switch.state == "off"

        with pytest.raises(HomeAssistantError, match="not found"):
            await hass.services.async_call(
                "switch", "turn_on", {"entity_id": switch.entity_id}, blocking=True
            )
        assert hass.states.get(switch.entity_id).state == "off"

    # Turning step-ca off in the options clears the issue
    hass.config_entries.async_update_entry(entry, options={"enable_step_ca": False})
    await hass.async_block_till_done()
    assert issues.async_get_issue("easy_https", "step_ca_not_running") is None
