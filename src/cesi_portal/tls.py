"""Vérification TLS du portail : c'est ce qui empêche l'interception.

Deux modes, du plus au moins standard :

1. Le certificat du portail est signé par une autorité reconnue
   -> vérification TLS classique (chaîne + nom d'hôte), rien à configurer.
2. Le FortiGate utilise un certificat auto-signé (cas fréquent)
   -> on « épingle » l'empreinte SHA-256 du certificat : toute connexion dont
      le certificat ne correspond pas EXACTEMENT est coupée avant l'envoi
      du moindre octet de requête (donc avant le mot de passe).

On ne désactive JAMAIS la vérification sans épinglage (l'ancien `curl -k`).
"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def normalize_fingerprint(fp: str) -> str:
    """'AB:CD:…' ou 'abcd…' -> 'abcd…' (64 caractères hex) ; ValueError sinon."""
    cleaned = fp.replace(":", "").replace(" ", "").strip().lower()
    if not _HEX64.match(cleaned):
        raise ValueError("Empreinte SHA-256 invalide (64 caractères hexadécimaux attendus).")
    return cleaned


def pretty_fingerprint(fp: str) -> str:
    fp = normalize_fingerprint(fp)
    return ":".join(fp[i : i + 2] for i in range(0, 64, 2)).upper()


def host_port(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"URL de portail invalide (https obligatoire) : {url}")
    return parts.hostname, parts.port or 443


def fetch_fingerprint(url: str, timeout: float = 8.0) -> str:
    """Récupère l'empreinte du certificat présenté par le serveur.

    ATTENTION : cette lecture n'est pas authentifiée (c'est le principe du
    « trust on first use »). L'utilisateur doit la comparer avec une source
    sûre (un camarade, le service info) avant de l'accepter.
    """
    host, port = host_port(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # lecture seule du certificat, aucune donnée envoyée
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest()


def is_publicly_trusted(url: str, timeout: float = 8.0) -> bool:
    """True si le certificat passe la vérification standard (CA + nom d'hôte)."""
    try:
        requests.head(url, timeout=timeout, verify=True, allow_redirects=False)
        return True
    except requests.exceptions.SSLError:
        return False


class PinnedAdapter(HTTPAdapter):
    """Adaptateur requests qui n'accepte QUE le certificat d'empreinte donnée.

    urllib3 compare l'empreinte juste après la poignée de main TLS et lève
    une erreur avant d'envoyer la requête si elle ne correspond pas.
    """

    def __init__(self, sha256_hex: str, **kwargs):
        self._fingerprint = normalize_fingerprint(sha256_hex)
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["assert_fingerprint"] = self._fingerprint
        super().init_poolmanager(*args, **kwargs)

    def send(self, request, **kwargs):
        # La validation de chaîne est remplacée par l'épinglage, plus strict :
        # seul CE certificat précis est accepté.
        kwargs["verify"] = False
        return super().send(request, **kwargs)


def origin_key(url: str) -> str:
    """'https://wifi.viacesi.fr:1003/x' -> 'wifi.viacesi.fr:1003' (clé des empreintes)."""
    host, port = host_port(url)
    return f"{host.lower()}:{port}"


def make_session(pins: dict[str, str] | None = None) -> requests.Session:
    """Session HTTP ; chaque portail épinglé reçoit son adaptateur dédié."""
    session = requests.Session()
    session.verify = True
    session.headers["User-Agent"] = "cesi-portal-login"
    for key, fp in (pins or {}).items():
        host, _, port = key.rpartition(":")
        session.mount(f"https://{host}:{port}/", PinnedAdapter(fp))
        if port == "443":
            session.mount(f"https://{host}/", PinnedAdapter(fp))
    return session
