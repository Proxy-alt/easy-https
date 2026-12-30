"""Tests for StepCAManager in Easy HTTPS component."""

import json
from unittest.mock import patch

import pytest

from custom_components.easy_https import step_ca
from custom_components.easy_https.step_ca import StepCAError, StepCAManager


def _program(tmp_path, body):
    """Return the path of a stand-in for the step-ca program."""
    path = tmp_path / "step-ca"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    return str(path)


def test_step_ca_config_preparation(tmp_path):
    mgr = StepCAManager(config_dir=str(tmp_path), extra_names=["192.168.1.100", "localhost"])
    config_path = mgr.prepare_config(
        intermediate_cert_path="/path/to/sec_inter.pem",
        intermediate_key_path="/path/to/sec_inter_key.pem",
        root_cert_path="/path/to/root.pem",
    )
    with open(config_path, encoding="utf-8") as file:
        data = json.load(file)

    assert data["root"] == "/path/to/root.pem"
    assert data["crt"] == "/path/to/sec_inter.pem"
    assert data["key"] == "/path/to/sec_inter_key.pem"
    # Clients on the network connect by these, so step-ca's own certificate needs them
    assert "192.168.1.100" in data["dnsNames"]
    assert data["dnsNames"].count("localhost") == 1

    # "type" selects an external CA service; step-ca refuses to start on unknown values
    assert "type" not in data["authority"]
    (provisioner,) = data["authority"]["provisioners"]
    assert provisioner["type"] == "ACME"
    assert provisioner["claims"]["maxTLSCertDuration"] == "2160h"


async def test_missing_program_is_an_error(tmp_path):
    mgr = StepCAManager(config_dir=str(tmp_path))
    with patch.object(step_ca.shutil, "which", return_value=None):
        with pytest.raises(StepCAError, match="not found"):
            await mgr.async_start("ca.json")
    assert not mgr.is_running


async def test_program_that_exits_is_an_error(tmp_path):
    mgr = StepCAManager(config_dir=str(tmp_path))
    program = _program(tmp_path, "echo 'bad config' >&2; exit 2")
    with (
        patch.object(step_ca.shutil, "which", return_value=program),
        patch.object(step_ca, "STARTUP_GRACE_SECONDS", 10),
        pytest.raises(StepCAError, match="code 2: bad config"),
    ):
        await mgr.async_start("ca.json")
    assert not mgr.is_running


async def test_start_and_stop(tmp_path):
    mgr = StepCAManager(config_dir=str(tmp_path))
    program = _program(tmp_path, "exec sleep 60")
    with (
        patch.object(step_ca.shutil, "which", return_value=program),
        patch.object(step_ca, "STARTUP_GRACE_SECONDS", 0.2),
    ):
        await mgr.async_start("ca.json")
    assert mgr.is_running
    await mgr.async_stop()
    assert not mgr.is_running
