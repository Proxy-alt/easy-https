"""step-ca server configuration and process manager for Easy HTTPS integration."""

import asyncio
import json
import logging
import os
import shutil
from typing import List, Optional

_LOGGER = logging.getLogger(__name__)

# step-ca validates its config on startup; one that survives this long is running
STARTUP_GRACE_SECONDS = 1


class StepCAError(Exception):
    """step-ca could not be started."""


class StepCAManager:
    """Manages the step-ca server process."""

    def __init__(
        self,
        config_dir: str,
        listen_address: str = ":8443",
        extra_names: Optional[List[str]] = None,
    ):
        self.config_dir = config_dir
        self.listen_address = listen_address
        # Names and IPs clients on the network use to reach step-ca
        self.extra_names = extra_names or []
        self.process: Optional[asyncio.subprocess.Process] = None

    @property
    def step_ca_path(self) -> Optional[str]:
        """Find step-ca executable on the system PATH."""
        return shutil.which("step-ca")

    @property
    def is_running(self) -> bool:
        """Return True if the step-ca process is currently running."""
        return self.process is not None and self.process.returncode is None

    def is_installed(self) -> bool:
        """Return True if step-ca binary is installed and executable."""
        return self.step_ca_path is not None

    def prepare_config(
        self,
        intermediate_cert_path: str,
        intermediate_key_path: str,
        root_cert_path: str,
    ) -> str:
        """Create step-ca ca.json configuration pointing to Secondary Intermediate CA."""
        os.makedirs(self.config_dir, exist_ok=True)
        config_path = os.path.join(self.config_dir, "ca.json")
        db_path = os.path.join(self.config_dir, "db")

        ca_config = {
            "root": root_cert_path,
            "crt": intermediate_cert_path,
            "key": intermediate_key_path,
            "address": self.listen_address,
            "dnsNames": list(
                dict.fromkeys(
                    ["localhost", "127.0.0.1", "homeassistant", "homeassistant.local"]
                    + self.extra_names
                )
            ),
            "logger": {"format": "text"},
            "db": {
                "type": "badgerv2",
                "dataSource": db_path,
            },
            "authority": {
                "provisioners": [
                    {
                        "type": "ACME",
                        "name": "acme",
                        "claims": {
                            "minTLSCertDuration": "24h",
                            "maxTLSCertDuration": "2160h",
                            "defaultTLSCertDuration": "2160h"
                        }
                    }
                ]
            },
            "tls": {
                "cipherSuites": [
                    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
                ],
                "minVersion": 1.2,
                "maxVersion": 1.3
            }
        }

        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(ca_config, f, indent=2)

        _LOGGER.info("step-ca configuration written to %s", config_path)
        return config_path

    async def async_start(self, config_path: str) -> None:
        """Start step-ca. Raises StepCAError if it is not installed or does not stay up."""
        if self.is_running:
            _LOGGER.info("step-ca is already running (PID: %s)", self.process.pid)
            return

        binary = self.step_ca_path
        if binary is None:
            raise StepCAError("the step-ca program was not found on Home Assistant's PATH")

        try:
            process = await asyncio.create_subprocess_exec(
                binary,
                config_path,
                "--password-file",
                "/dev/null",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as err:
            raise StepCAError(f"{binary} could not be run: {err}") from err

        try:
            async with asyncio.timeout(STARTUP_GRACE_SECONDS):
                await process.wait()
        except TimeoutError:
            self.process = process
            asyncio.get_running_loop().create_task(self._drain_stderr(process))
            _LOGGER.info("step-ca started with PID %s", process.pid)
            return

        stderr = (await process.stderr.read()).decode(errors="replace").strip()
        raise StepCAError(f"step-ca exited with code {process.returncode}: {stderr}")

    async def _drain_stderr(self, process: asyncio.subprocess.Process) -> None:
        """Consume step-ca stderr so the pipe never fills, logging output at debug level."""
        try:
            while True:
                line = await process.stderr.readline()
                if not line:
                    break
                _LOGGER.debug("step-ca: %s", line.decode(errors="replace").rstrip())
        except Exception:
            pass

    async def async_stop(self) -> None:
        """Stop the step-ca process gracefully."""
        if self.process:
            if self.process.returncode is None:
                _LOGGER.info("Stopping step-ca process (PID: %s)...", self.process.pid)
                self.process.terminate()
                try:
                    async with asyncio.timeout(5):
                        await self.process.wait()
                except asyncio.TimeoutError:
                    _LOGGER.warning("step-ca did not terminate gracefully, killing process.")
                    self.process.kill()
            self.process = None
