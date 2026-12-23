"""On-disk storage for the Easy HTTPS PKI.

Everything the integration depends on lives in the private storage directory. The
SSL directory only receives published copies, and files there that were not created
by Easy HTTPS are never overwritten. All functions do blocking I/O.
"""

import logging
import os
import tempfile
from dataclasses import dataclass
from typing import List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from .pki import DEFAULT_ORGANIZATION, PKIEngine

_LOGGER = logging.getLogger(__name__)

# Used when the standard file names are already taken by someone else's certificates
FALLBACK_PREFIX = "easy_https_"


class PKIStoreError(Exception):
    """The PKI on disk cannot be used safely."""


class RootPasswordError(PKIStoreError):
    """The Root CA key is needed, but the password is missing or wrong."""


@dataclass(frozen=True)
class PublishedPaths:
    """Certificate files published to the SSL directory."""

    privkey: str
    cert: str
    fullchain: str
    root_cert: str

    @classmethod
    def build(cls, ssl_dir: str, prefix: str = "") -> "PublishedPaths":
        """Return the paths used in ssl_dir for a file name prefix."""
        return cls(
            privkey=os.path.join(ssl_dir, f"{prefix}privkey.pem"),
            cert=os.path.join(ssl_dir, f"{prefix}cert.pem"),
            fullchain=os.path.join(ssl_dir, f"{prefix}fullchain.pem"),
            root_cert=os.path.join(ssl_dir, f"{prefix}root_ca.pem"),
        )


def write_file(path: str, data: bytes, mode: int = 0o644) -> None:
    """Atomically write a file; it never exists with wider permissions than mode."""
    # mkstemp creates the file with 0600
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".easy_https_")
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        if mode != 0o600:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        os.unlink(tmp_path)
        raise


def _read(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as file:
            return file.read()
    except FileNotFoundError:
        return None


def _public_bytes(key) -> bytes:
    """Return a comparable form of a public key."""
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _private_key_public_bytes(pem: bytes) -> Optional[bytes]:
    """Return the public half of an unencrypted private key, or None if unreadable."""
    try:
        return _public_bytes(serialization.load_pem_private_key(pem, password=None).public_key())
    except (ValueError, TypeError):
        return None


def _load_own_cert(pem: Optional[bytes]) -> Optional[x509.Certificate]:
    """Parse a certificate, returning None unless Easy HTTPS issued it."""
    if pem is None:
        return None
    try:
        cert = x509.load_pem_x509_certificate(pem)
    except ValueError:
        return None
    organizations = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if any(attr.value == DEFAULT_ORGANIZATION for attr in organizations):
        return cert
    return None


class PKIStore:
    """Creates, repairs and publishes the certificate chain."""

    def __init__(self, storage_dir: str, ssl_dir: str, legacy_ssl_dirs: Optional[List[str]] = None):
        self.storage_dir = storage_dir
        self.ssl_dir = ssl_dir
        # Older versions kept the only copy of the root certificate in an SSL directory
        self._root_search_dirs = list(dict.fromkeys([ssl_dir, *(legacy_ssl_dirs or [])]))
        self.published: Optional[PublishedPaths] = None

        self.root_key_path = os.path.join(storage_dir, "root_ca_key.pem")
        self.root_cert_path = os.path.join(storage_dir, "root_ca.pem")
        self.ha_inter_key_path = os.path.join(storage_dir, "ha_intermediate_key.pem")
        self.ha_inter_cert_path = os.path.join(storage_dir, "ha_intermediate.pem")
        self.sec_inter_key_path = os.path.join(storage_dir, "secondary_intermediate_key.pem")
        self.sec_inter_cert_path = os.path.join(storage_dir, "secondary_intermediate.pem")
        self.leaf_key_path = os.path.join(storage_dir, "ha_leaf_key.pem")

    def issue(
        self,
        password: Optional[str],
        ip_addresses: List[str],
        additional_domains: Optional[List[str]] = None,
    ) -> PublishedPaths:
        """Ensure the CA chain is sound, then issue and publish a new leaf certificate.

        The password is only needed when the Root CA has to sign something. Raises
        RootPasswordError if it is needed and does not unlock the Root CA key.
        """
        self._secure_storage()
        root_cert_pem = self._ensure_root(password)
        inter_key_pem, inter_cert_pem = self._ensure_intermediate(
            "Easy HTTPS HA Intermediate CA",
            self.ha_inter_key_path,
            self.ha_inter_cert_path,
            root_cert_pem,
            password,
        )
        self._ensure_intermediate(
            "Easy HTTPS Secondary Intermediate CA",
            self.sec_inter_key_path,
            self.sec_inter_cert_path,
            root_cert_pem,
            password,
        )

        paths = self._resolve_published_paths()
        if self.published is not None and paths != self.published:
            raise PKIStoreError(
                f"Certificate files in {self.ssl_dir} were replaced by another program. "
                "Reload Easy HTTPS to publish under different file names."
            )

        key_pem, cert_pem, fullchain_pem = PKIEngine.create_leaf_certificate(
            intermediate_key_pem=inter_key_pem,
            intermediate_cert_pem=inter_cert_pem,
            ip_addresses=ip_addresses,
            additional_domains=additional_domains,
        )
        # The private copy goes first: it identifies the published key as ours even if
        # we are interrupted before the matching certificate is written.
        write_file(self.leaf_key_path, key_pem, 0o600)
        write_file(paths.privkey, key_pem, 0o600)
        write_file(paths.cert, cert_pem)
        write_file(paths.fullchain, fullchain_pem)
        write_file(paths.root_cert, root_cert_pem)
        self.published = paths
        return paths

    def password_unlocks_root(self, password: str) -> bool:
        """Return True if the password decrypts the Root CA key."""
        try:
            self._load_root_key(password)
        except PKIStoreError:
            return False
        return True

    def _secure_storage(self) -> None:
        """Create the storage directory and tighten files written by older versions."""
        os.makedirs(self.storage_dir, mode=0o700, exist_ok=True)
        targets = [(self.storage_dir, 0o700)] + [
            (path, 0o600)
            for path in (self.root_key_path, self.ha_inter_key_path, self.sec_inter_key_path)
            if os.path.exists(path)
        ]
        for path, mode in targets:
            try:
                os.chmod(path, mode)
            except OSError as err:
                _LOGGER.warning("Could not restrict permissions of %s: %s", path, err)

    def _load_root_key(self, password: Optional[str]):
        key_pem = _read(self.root_key_path)
        if key_pem is None:
            raise PKIStoreError(
                f"The Root CA key {self.root_key_path} is missing. Restore it from a backup, "
                f"or delete {self.storage_dir} to start over with a new Root CA."
            )
        if not password:
            raise RootPasswordError("The Root CA password is required to sign certificates.")
        try:
            return serialization.load_pem_private_key(key_pem, password=password.encode("utf-8"))
        except ValueError as err:
            raise RootPasswordError("The password does not unlock the Root CA key.") from err

    def _ensure_root(self, password: Optional[str]) -> bytes:
        """Return the root certificate, creating a new root only for a new install."""
        cert_pem = _read(self.root_cert_path)
        if cert_pem is not None:
            return cert_pem

        if not os.path.exists(self.root_key_path) and not any(
            os.path.exists(path) for path in (self.ha_inter_key_path, self.sec_inter_key_path)
        ):
            if not password:
                raise RootPasswordError("A password is required to create the Root CA.")
            _LOGGER.info("Generating encrypted Root CA")
            key_pem, cert_pem = PKIEngine.create_root_ca(password)
            write_file(self.root_key_path, key_pem, 0o600)
        else:
            root_public = _public_bytes(self._load_root_key(password).public_key())
            cert_pem = self._find_legacy_root(root_public)
            if cert_pem is None:
                _LOGGER.warning("Root CA certificate is missing; rebuilding it from the Root CA key")
                _, cert_pem = PKIEngine.create_root_ca(
                    password, existing_key_pem=_read(self.root_key_path)
                )
        write_file(self.root_cert_path, cert_pem)
        return cert_pem

    def _find_legacy_root(self, root_public: bytes) -> Optional[bytes]:
        """Find the root certificate that older versions kept only in an SSL directory."""
        for directory in self._root_search_dirs:
            pem = _read(os.path.join(directory, "root_ca.pem"))
            cert = _load_own_cert(pem)
            if cert is not None and _public_bytes(cert.public_key()) == root_public:
                return pem
        return None

    def _ensure_intermediate(
        self,
        name: str,
        key_path: str,
        cert_path: str,
        root_cert_pem: bytes,
        password: Optional[str],
    ) -> tuple[bytes, bytes]:
        """Return an intermediate that chains to the root, reissuing it if it does not."""
        key_pem = _read(key_path)
        cert_pem = _read(cert_path)
        if key_pem is not None and self._intermediate_is_sound(key_pem, cert_pem, root_cert_pem):
            return key_pem, cert_pem

        _LOGGER.info("Issuing %s", name)
        self._load_root_key(password)  # raises a clear error if signing is impossible
        new_key_pem, cert_pem = PKIEngine.create_intermediate_ca(
            name=name,
            root_key_pem=_read(self.root_key_path),
            root_key_password=password,
            root_cert_pem=root_cert_pem,
            existing_key_pem=key_pem,
        )
        if key_pem is None:
            key_pem = new_key_pem
            write_file(key_path, key_pem, 0o600)
        write_file(cert_path, cert_pem)
        return key_pem, cert_pem

    @staticmethod
    def _intermediate_is_sound(
        key_pem: bytes, cert_pem: Optional[bytes], root_cert_pem: bytes
    ) -> bool:
        cert = _load_own_cert(cert_pem)
        if cert is None or _public_bytes(cert.public_key()) != _private_key_public_bytes(key_pem):
            return False
        try:
            cert.verify_directly_issued_by(x509.load_pem_x509_certificate(root_cert_pem))
            # Certificates from older versions lack this, and strict TLS clients reject them
            cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        except (InvalidSignature, ValueError, TypeError, x509.ExtensionNotFound):
            return False
        return True

    def _resolve_published_paths(self) -> PublishedPaths:
        """Choose file names in the SSL directory that do not clobber foreign files."""
        standard = PublishedPaths.build(self.ssl_dir)
        fallback = PublishedPaths.build(self.ssl_dir, FALLBACK_PREFIX)
        # Once the fallback names are in use, configuration.yaml points at them: keep them
        if not os.path.exists(fallback.fullchain) and self._is_ours(standard):
            return standard
        if self._is_ours(fallback):
            return fallback
        raise PKIStoreError(
            f"Refusing to overwrite certificate files in {self.ssl_dir} that were not "
            f"created by Easy HTTPS. Move the {FALLBACK_PREFIX}*.pem files elsewhere and reload."
        )

    def _is_ours(self, paths: PublishedPaths) -> bool:
        """Return True if every file at these paths is absent or was written by us."""
        own_keys = set()
        for path in (paths.cert, paths.fullchain, paths.root_cert):
            pem = _read(path)
            if pem is None:
                continue
            cert = _load_own_cert(pem)
            if cert is None:
                return False
            own_keys.add(_public_bytes(cert.public_key()))

        key_pem = _read(paths.privkey)
        if key_pem is None:
            return True
        if key_pem == _read(self.leaf_key_path):
            return True
        return _private_key_public_bytes(key_pem) in own_keys
