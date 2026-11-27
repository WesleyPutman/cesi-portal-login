"""Stockage du mot de passe dans le coffre natif de l'OS, via `keyring`.

- Windows : Gestionnaire d'identifiants (chiffré par DPAPI, lié à la session)
- macOS   : Trousseau (Keychain)
- Linux   : Secret Service (GNOME Keyring / KWallet), déverrouillé au login

Si aucun coffre sûr n'est disponible, on REFUSE de stocker plutôt que de
retomber silencieusement sur un fichier en clair.
"""

from __future__ import annotations

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

SERVICE = "cesi-portal-login"

# Backends qui ne protègent pas réellement le secret.
_UNSAFE_BACKEND_MODULES = ("keyring.backends.fail", "keyrings.alt", "keyring.backends.null")


class CredentialStoreError(RuntimeError):
    pass


def backend_name() -> str:
    kr = keyring.get_keyring()
    return f"{type(kr).__module__}.{type(kr).__name__}"


def ensure_secure_backend() -> None:
    kr = keyring.get_keyring()
    module = type(kr).__module__
    if module.startswith(_UNSAFE_BACKEND_MODULES):
        raise CredentialStoreError(
            "Aucun coffre à secrets sécurisé n'est disponible sur ce système "
            f"(backend détecté : {backend_name()}). Sous Linux, installe et "
            "démarre gnome-keyring ou KWallet."
        )


def save_password(username: str, password: str) -> None:
    if not username or not password:
        raise CredentialStoreError("Identifiant et mot de passe obligatoires.")
    ensure_secure_backend()
    try:
        keyring.set_password(SERVICE, username, password)
    except KeyringError as exc:
        raise CredentialStoreError(f"Écriture dans le coffre impossible : {exc}") from exc


def get_password(username: str) -> str | None:
    if not username:
        return None
    ensure_secure_backend()
    try:
        return keyring.get_password(SERVICE, username)
    except KeyringError as exc:
        raise CredentialStoreError(f"Lecture du coffre impossible : {exc}") from exc


def delete_password(username: str) -> None:
    if not username:
        return
    try:
        keyring.delete_password(SERVICE, username)
    except PasswordDeleteError:
        pass  # déjà absent
    except KeyringError as exc:
        raise CredentialStoreError(f"Suppression impossible : {exc}") from exc
