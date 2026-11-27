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
from urllib.parse import urlsplit

from platformdirs import user_config_dir

APP_NAME = "cesi-portal-login"

# Hôtes de portail CESI autorisés à recevoir les identifiants :
# - lan.viacesi.fr  : réseau filaire (prises murales)
# - wifi.viacesi.fr : Wi-Fi « CESI Hotspot »
DEFAULT_PORTAL_HOSTS = ("lan.viacesi.fr", "wifi.viacesi.fr")
# Endpoint de détection standard : renvoie 204 sans corps quand on est en ligne.
# Tant qu'on n'est pas authentifié, le FortiGate intercepte la requête HTTP
# et renvoie à la place une redirection vers .../fgtauth?<magic>.
DEFAULT_PROBE_URL = "http://connectivitycheck.gstatic.com/generate_204"


@dataclass
class Config:
    username: str = ""
    portal_hosts: list[str] = field(default_factory=lambda: list(DEFAULT_PORTAL_HOSTS))
    probe_url: str = DEFAULT_PROBE_URL
    # Empreintes SHA-256 épinglées, par "hôte:port", pour les portails dont le
    # certificat n'est pas signé par une autorité reconnue.
    pins: dict[str, str] = field(default_factory=dict)
    # Dernier portail détecté (ex. https://wifi.viacesi.fr:1003)
    last_portal: str = ""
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
    # Migration depuis la v0.1.0 (un seul portail, une seule empreinte)
    old_url, old_pin = data.pop("portal_url", ""), data.pop("pinned_sha256", "")
    if old_pin and old_url:
        parts = urlsplit(old_url)
        data.setdefault("pins", {})[f"{parts.hostname}:{parts.port or 443}"] = old_pin
    known = {k: v for k, v in data.items() if k in Config.__dataclass_fields__}
    cfg = Config(**known)
    for host in DEFAULT_PORTAL_HOSTS:  # nouveaux portails par défaut
        if host not in cfg.portal_hosts:
            cfg.portal_hosts.append(host)
    return cfg


def save(cfg: Config) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(cfg), indent=2), encoding="utf-8")
    if os.name == "posix":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)
