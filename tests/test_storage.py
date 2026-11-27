"""Coffre à secrets, config et démarrage automatique."""

import sys

import keyring
import pytest
from keyring.backend import KeyringBackend

from cesi_portal import autostart, config, credentials


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self):
        self.store = {}

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def get_password(self, service, username):
        return self.store.get((service, username))

    def delete_password(self, service, username):
        self.store.pop((service, username), None)


@pytest.fixture
def mem_keyring():
    previous = keyring.get_keyring()
    kr = MemoryKeyring()
    keyring.set_keyring(kr)
    yield kr
    keyring.set_keyring(previous)


def test_password_roundtrip(mem_keyring):
    credentials.save_password("jean", "pw")
    assert credentials.get_password("jean") == "pw"
    credentials.delete_password("jean")
    assert credentials.get_password("jean") is None


def test_refuses_insecure_backend():
    from keyring.backends.fail import Keyring as FailKeyring

    previous = keyring.get_keyring()
    keyring.set_keyring(FailKeyring())
    try:
        with pytest.raises(credentials.CredentialStoreError):
            credentials.save_password("jean", "pw")
    finally:
        keyring.set_keyring(previous)


def test_config_never_contains_password(tmp_path, monkeypatch, mem_keyring):
    monkeypatch.setenv("CESI_PORTAL_CONFIG_DIR", str(tmp_path))
    credentials.save_password("jean", "TopSecret123")
    cfg = config.Config(username="jean")
    config.save(cfg)
    text = (tmp_path / "config.json").read_text()
    assert "TopSecret123" not in text
    assert config.load().username == "jean"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="chemin XDG")
def test_linux_autostart(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert not autostart.is_enabled()
    autostart.set_enabled(True)
    desktop = tmp_path / "autostart" / "cesi-portal-login.desktop"
    content = desktop.read_text()
    assert "--minimized" in content and "Exec=" in content
    assert autostart.is_enabled()
    autostart.set_enabled(False)
    assert not desktop.exists()


def test_config_migration_from_v010(tmp_path, monkeypatch):
    monkeypatch.setenv("CESI_PORTAL_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.json").write_text(
        '{"username": "jean", "portal_url": "https://lan.viacesi.fr:1003", "pinned_sha256": "'
        + "ab" * 32
        + '"}'
    )
    cfg = config.load()
    assert cfg.pins == {"lan.viacesi.fr:1003": "ab" * 32}
    assert "wifi.viacesi.fr" in cfg.portal_hosts
