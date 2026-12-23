"""Tests for safe storage, repair and publishing of the PKI."""

import datetime
import os
import ssl
import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from custom_components.easy_https.pki_store import (
    PKIStore,
    PKIStoreError,
    RootPasswordError,
)

PASSWORD = "SuperSecretPassword123!"
IPS = ["192.168.1.100"]


@pytest.fixture
def dirs(tmp_path):
    storage, ssl_dir = tmp_path / "storage", tmp_path / "ssl"
    ssl_dir.mkdir()
    return storage, ssl_dir


def make_store(dirs, **kwargs):
    return PKIStore(str(dirs[0]), str(dirs[1]), **kwargs)


def foreign_pair():
    """Return (key, self-signed cert) as another ACME client would leave in /ssl."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Let's Encrypt")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        cert.public_bytes(serialization.Encoding.PEM),
    )


def handshake(root_pem, fullchain, privkey, strict=True):
    """Complete an in-memory TLS handshake that trusts only the given root."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(fullchain, privkey)
    client_ctx = ssl.create_default_context(cadata=root_pem.decode())
    if strict:
        client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    else:
        client_ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    to_client, to_server = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(to_client, to_server, server_hostname="homeassistant.local")
    server = server_ctx.wrap_bio(to_server, to_client, server_side=True)
    pending = [client, server]
    for _ in range(10):
        for side in list(pending):
            try:
                side.do_handshake()
                pending.remove(side)
            except ssl.SSLWantReadError:
                pass
        if not pending:
            return
    raise AssertionError("handshake did not complete")


def without_aki(cert_pem, signer_key):
    """Re-sign a certificate the way older versions did, with no AKI extension."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    builder = (
        x509.CertificateBuilder()
        .subject_name(cert.subject)
        .issuer_name(cert.issuer)
        .public_key(cert.public_key())
        .serial_number(cert.serial_number)
        .not_valid_before(cert.not_valid_before_utc)
        .not_valid_after(cert.not_valid_after_utc)
    )
    for ext in cert.extensions:
        if not isinstance(ext.value, x509.AuthorityKeyIdentifier):
            builder = builder.add_extension(ext.value, ext.critical)
    return builder.sign(signer_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def legacy(dirs):
    """Turn a fresh install into the on-disk layout of version 1.0.0."""
    storage, ssl_dir = dirs
    store = make_store(dirs)
    store.issue(PASSWORD, IPS)
    root_key = store._load_root_key(PASSWORD)
    for name in ("ha_intermediate.pem", "secondary_intermediate.pem"):
        path = storage / name
        path.write_bytes(without_aki(path.read_bytes(), root_key))
    inter_pem = (storage / "ha_intermediate.pem").read_bytes()
    inter_key = serialization.load_pem_private_key(
        (storage / "ha_intermediate_key.pem").read_bytes(), None
    )
    leaf_pem = without_aki((ssl_dir / "cert.pem").read_bytes(), inter_key)
    (ssl_dir / "cert.pem").write_bytes(leaf_pem)
    (ssl_dir / "fullchain.pem").write_bytes(leaf_pem + inter_pem)
    (storage / "root_ca.pem").unlink()
    (storage / "ha_leaf_key.pem").unlink()
    for path in (*storage.glob("*_key.pem"), ssl_dir / "privkey.pem"):
        path.chmod(0o644)
    return dirs


# --- existing certificates -------------------------------------------------


@pytest.mark.parametrize(
    "present",
    [
        ("privkey.pem", "fullchain.pem"),
        ("privkey.pem",),
        ("fullchain.pem",),
        ("cert.pem",),
        ("root_ca.pem",),
    ],
)
def test_foreign_files_are_never_overwritten(dirs, present):
    key, cert = foreign_pair()
    before = {name: key if name == "privkey.pem" else cert for name in present}
    for name, content in before.items():
        (dirs[1] / name).write_bytes(content)

    paths = make_store(dirs).issue(PASSWORD, IPS)

    assert os.path.basename(paths.fullchain) == "easy_https_fullchain.pem"
    assert {name: (dirs[1] / name).read_bytes() for name in present} == before
    handshake((dirs[0] / "root_ca.pem").read_bytes(), paths.fullchain, paths.privkey)


def test_unreadable_key_counts_as_foreign(dirs):
    (dirs[1] / "privkey.pem").write_bytes(b"not a key we understand")
    make_store(dirs).issue(PASSWORD, IPS)
    assert (dirs[1] / "privkey.pem").read_bytes() == b"not a key we understand"


def test_fallback_names_are_kept_after_foreign_files_go_away(dirs):
    (dirs[1] / "fullchain.pem").write_bytes(foreign_pair()[1])
    first = make_store(dirs).issue(PASSWORD, IPS)
    (dirs[1] / "fullchain.pem").unlink()
    assert make_store(dirs).issue(None, IPS) == first


def test_renewal_does_not_overwrite_files_replaced_since_setup(dirs):
    store = make_store(dirs)
    paths = store.issue(PASSWORD, IPS)
    key, cert = foreign_pair()
    (dirs[1] / "privkey.pem").write_bytes(key)
    (dirs[1] / "fullchain.pem").write_bytes(cert)

    with pytest.raises(PKIStoreError, match="replaced by another program"):
        store.issue(None, IPS)

    assert (dirs[1] / "privkey.pem").read_bytes() == key
    assert (dirs[1] / "fullchain.pem").read_bytes() == cert
    assert make_store(dirs).issue(None, IPS) != paths


def test_interrupted_publish_keeps_standard_names(dirs):
    first = make_store(dirs).issue(PASSWORD, IPS)
    # New key published, but the certificates still belong to the previous key
    old_cert = (dirs[1] / "cert.pem").read_bytes()
    old_fullchain = (dirs[1] / "fullchain.pem").read_bytes()
    make_store(dirs).issue(None, IPS)
    (dirs[1] / "cert.pem").write_bytes(old_cert)
    (dirs[1] / "fullchain.pem").write_bytes(old_fullchain)

    assert make_store(dirs).issue(None, IPS) == first


# --- strict TLS ------------------------------------------------------------


def test_strict_tls_client_accepts_chain(dirs):
    paths = make_store(dirs).issue(PASSWORD, IPS)
    handshake((dirs[0] / "root_ca.pem").read_bytes(), paths.fullchain, paths.privkey)


def test_legacy_install_is_upgraded_without_changing_the_root(legacy):
    storage, ssl_dir = legacy
    root_before = (ssl_dir / "root_ca.pem").read_bytes()
    key_before = (storage / "ha_intermediate_key.pem").read_bytes()
    with pytest.raises(ssl.SSLError, match="Authority Key Identifier"):
        handshake(root_before, ssl_dir / "fullchain.pem", ssl_dir / "privkey.pem")

    paths = make_store(legacy).issue(PASSWORD, IPS)

    assert paths.fullchain == str(ssl_dir / "fullchain.pem")
    assert (storage / "root_ca.pem").read_bytes() == root_before
    assert (storage / "ha_intermediate_key.pem").read_bytes() == key_before
    handshake(root_before, paths.fullchain, paths.privkey)


# --- root and chain consistency --------------------------------------------


def test_published_root_is_restored(dirs):
    make_store(dirs).issue(PASSWORD, IPS)
    root = (dirs[1] / "root_ca.pem").read_bytes()
    (dirs[1] / "root_ca.pem").unlink()
    make_store(dirs).issue(None, IPS)
    assert (dirs[1] / "root_ca.pem").read_bytes() == root


def test_changed_ssl_dir_keeps_the_legacy_root(legacy, tmp_path):
    storage, old_ssl = legacy
    new_ssl = tmp_path / "new_ssl"
    new_ssl.mkdir()
    root = (old_ssl / "root_ca.pem").read_bytes()
    PKIStore(str(storage), str(new_ssl), legacy_ssl_dirs=[str(old_ssl)]).issue(PASSWORD, IPS)
    assert (new_ssl / "root_ca.pem").read_bytes() == root


def test_lost_root_certificate_is_rebuilt_for_the_same_key(legacy):
    trusted = (legacy[1] / "root_ca.pem").read_bytes()
    (legacy[1] / "root_ca.pem").unlink()
    paths = make_store(legacy).issue(PASSWORD, IPS)
    # Devices that trust the original root certificate still accept the chain
    handshake(trusted, paths.fullchain, paths.privkey)


def test_intermediates_from_another_root_are_reissued(dirs, tmp_path):
    make_store(dirs).issue(PASSWORD, IPS)
    other = (tmp_path / "other", tmp_path / "other_ssl")
    other[1].mkdir()
    make_store(other).issue(PASSWORD, IPS)
    for name in ("root_ca_key.pem", "root_ca.pem"):
        (dirs[0] / name).write_bytes((other[0] / name).read_bytes())

    paths = make_store(dirs).issue(PASSWORD, IPS)
    handshake((dirs[0] / "root_ca.pem").read_bytes(), paths.fullchain, paths.privkey)


def test_missing_root_key_is_not_silently_replaced(legacy):
    (legacy[0] / "root_ca_key.pem").unlink()
    with pytest.raises(PKIStoreError, match="missing"):
        make_store(legacy).issue(PASSWORD, IPS)
    assert not (legacy[0] / "root_ca_key.pem").exists()


# --- password and permissions ----------------------------------------------


def test_password_is_only_needed_to_sign_with_the_root(dirs):
    with pytest.raises(RootPasswordError):
        make_store(dirs).issue(None, IPS)
    make_store(dirs).issue(PASSWORD, IPS)
    make_store(dirs).issue(None, IPS)

    (dirs[0] / "ha_intermediate.pem").unlink()
    for password in (None, "wrong-password"):
        with pytest.raises(RootPasswordError):
            make_store(dirs).issue(password, IPS)
    make_store(dirs).issue(PASSWORD, IPS)


def test_private_keys_are_owner_only(legacy):
    storage, ssl_dir = legacy
    old_umask = os.umask(0)
    try:
        make_store(legacy).issue(PASSWORD, IPS)
    finally:
        os.umask(old_umask)
    keys = [*storage.glob("*_key.pem"), ssl_dir / "privkey.pem"]
    assert len(keys) == 5
    assert {stat.S_IMODE(path.stat().st_mode) for path in keys} == {0o600}
    assert stat.S_IMODE(storage.stat().st_mode) == 0o700
    assert not list(ssl_dir.glob(".easy_https_*"))
