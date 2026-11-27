"""Paramètres NON secrets de l'appli (jamais le mot de passe).

Stockés en JSON dans le dossier de config de l'utilisateur :
- Linux   : ~/.config/cesi-portal-login/config.json
- Windows : %APPDATA%\\cesi-portal-login\\config.json
- macOS   : ~/Library/Application Support/cesi-portal-login/config.json
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

from platformdirs import user_config_dir

APP_NAME = "cesi-portal-login"

DEFAULT_PORTAL_URL = "https://lan.viacesi.fr:1003"
# Endpoint de détection standard : renvoie 204 sans corps quand on est en ligne.
# Tant qu'on n'est pas authentifié, le FortiGate intercepte la requête HTTP
# et renvoie à la place une redirection vers .../fgtauth?<magic>.
DEFAULT_PROBE_URL = "http://connectivitycheck.gstatic.com/generate_204"


@dataclass
class Config:
    username: str = ""
    portal_url: str = DEFAULT_PORTAL_URL
    probe_url: str = DEFAULT_PROBE_URL
    # Empreinte SHA-256 (hex) du certificat du portail, si celui-ci n'est pas
    # signé par une autorité reconnue. Vide = vérification TLS classique.
    pinned_sha256: str = ""
    check_interval_s: int = 60
    autostart: bool = False
    extra: dict = field(default_factory=dict)


def config_path() -> Path:
    override = os.environ.get("CESI_PORTAL_CONFIG_DIR")
    base = Path(override) if override else Path(user_config_dir(APP_NAME, appauthor=False))
    return base / "config.json"


def load() -> Config:
    path = config_path()
    if not path.exists():
        return Config()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Config()
    known = {k: v for k, v in data.items() if k in Config.__dataclass_fields__}
    return Config(**known)


def save(cfg: Config) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(cfg), indent=2), encoding="utf-8")
    if os.name == "posix":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)
