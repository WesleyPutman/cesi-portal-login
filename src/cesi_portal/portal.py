"""Logique du portail captif FortiGate du CESI (sans interface graphique).

Séquence reprise du script auth-cesi.sh, avec les garde-fous en plus :

1. Sonde HTTP : en ligne (204) ? ou interceptée par le FortiGate (fgtauth?<magic>) ?
2. GET  <portail>/fgtauth?<magic>     -> page de charte
3. POST <portail>/  answer=1          -> acceptation de la charte
4. POST <portail>/  username/password -> authentification
5. Nouvelle sonde pour confirmer.

Règles de sécurité appliquées ici :
- de la réponse HTTP (non chiffrée, donc falsifiable) on ne garde QUE le jeton
  magic, validé par regex ; l'adresse du portail vient de la config, jamais
  de la réponse ;
- un formulaire dont l'action sort du portail configuré fait tout avorter ;
- le mot de passe ne part qu'en HTTPS, vers le portail vérifié (cf. tls.py) ;
- le mot de passe n'est jamais journalisé.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import requests

from .tls import host_port

log = logging.getLogger(__name__)

TIMEOUT = 10
_MAGIC_RE = re.compile(r"(https?://[A-Za-z0-9.\-]+(?::\d+)?)?/fgtauth\?([0-9a-fA-F]{4,64})\b")


class Status(Enum):
    ONLINE = "online"  # accès Internet OK
    CAPTIVE = "captive"  # portail CESI détecté, authentification requise
    OFFLINE = "offline"  # pas de réseau du tout
    UNKNOWN = "unknown"  # autre réseau / autre portail : on ne fait rien


@dataclass
class ProbeResult:
    status: Status
    magic: str = ""
    portal: str = ""  # origine du portail détecté, ex. https://wifi.viacesi.fr:1003
    detail: str = ""


class Outcome(Enum):
    CONNECTED = "connected"
    ALREADY_ONLINE = "already_online"
    AUTH_FAILED = "auth_failed"  # mauvais identifiants : NE PAS réessayer en boucle
    TLS_ERROR = "tls_error"  # certificat inattendu : interception possible
    NO_PORTAL = "no_portal"  # pas sur le réseau CESI
    ERROR = "error"


@dataclass
class LoginResult:
    outcome: Outcome
    message: str
    portal: str = ""


class PortalError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Sonde
# --------------------------------------------------------------------------- #
def probe(session: requests.Session, probe_url: str, portal_hosts: list[str]) -> ProbeResult:
    try:
        r = session.get(probe_url, timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as exc:
        return ProbeResult(Status.OFFLINE, detail=type(exc).__name__)

    if r.status_code == 204:
        return ProbeResult(Status.ONLINE)

    haystack = r.headers.get("Location", "") + "\n" + r.text[:50_000]
    m = _MAGIC_RE.search(haystack)
    if not m:
        return ProbeResult(Status.UNKNOWN, detail=f"HTTP {r.status_code}, pas de portail FortiGate")

    found_origin, magic = m.group(1), m.group(2).lower()
    allowed = [h.lower() for h in portal_hosts]
    if not found_origin:
        # Lien relatif (rare) : on retombe sur le premier portail configuré.
        return ProbeResult(Status.CAPTIVE, magic=magic, portal=f"https://{allowed[0]}:1003")
    parts = urlsplit(found_origin)
    host = (parts.hostname or "").lower()
    if host not in allowed:
        # Portail FortiGate d'un AUTRE réseau : on n'y envoie pas nos identifiants.
        return ProbeResult(Status.UNKNOWN, detail=f"portail inattendu : {host}")
    if parts.scheme != "https":
        return ProbeResult(Status.UNKNOWN, detail=f"portail non chiffré refusé : {host}")
    return ProbeResult(Status.CAPTIVE, magic=magic, portal=f"https://{host}:{parts.port or 443}")


# --------------------------------------------------------------------------- #
# Lecture des formulaires HTML
# --------------------------------------------------------------------------- #
@dataclass
class Form:
    action: str = ""
    method: str = "get"
    inputs: list[dict] = field(default_factory=list)

    def field_names(self) -> set[str]:
        return {i["name"] for i in self.inputs if i.get("name")}

    def password_field(self) -> str | None:
        for i in self.inputs:
            if i.get("type") == "password" and i.get("name"):
                return i["name"]
        return None

    def username_field(self) -> str | None:
        for i in self.inputs:
            if i.get("type") in ("text", "email", "") and i.get("name") and i["name"] != "magic":
                return i["name"]
        return None

    def hidden_values(self) -> dict[str, str]:
        return {
            i["name"]: i.get("value", "") for i in self.inputs if i.get("name") and i.get("type") == "hidden"
        }


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms: list[Form] = []
        self._current: Form | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current = Form(action=a.get("action", ""), method=a.get("method", "get").lower())
            self.forms.append(self._current)
        elif tag == "input" and self._current is not None:
            self._current.inputs.append(
                {
                    "name": a.get("name", ""),
                    "type": a.get("type", "text").lower(),
                    "value": a.get("value", ""),
                }
            )

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None


def parse_forms(html: str) -> list[Form]:
    p = _FormParser()
    p.feed(html)
    return p.forms


def _safe_action(base_url: str, action: str, portal_url: str) -> str:
    """Résout l'action du formulaire et vérifie qu'elle reste sur le portail en HTTPS."""
    target = urljoin(base_url, action or "/")
    parts = urlsplit(target)
    exp_host, exp_port = host_port(portal_url)
    if (
        parts.scheme != "https"
        or (parts.hostname or "").lower() != exp_host.lower()
        or (parts.port or 443) != exp_port
    ):
        raise PortalError(f"Formulaire pointant hors du portail ({target}) : abandon par sécurité.")
    return target


def _looks_like_login(form: Form) -> bool:
    return form.password_field() is not None


def _looks_like_charter(form: Form) -> bool:
    return "answer" in form.field_names()


# --------------------------------------------------------------------------- #
# Authentification
# --------------------------------------------------------------------------- #
def login(
    session: requests.Session,
    portal_hosts: list[str],
    probe_url: str,
    username: str,
    password: str,
    confirm_delay: float = 1.5,
) -> LoginResult:
    first = probe(session, probe_url, portal_hosts)
    if first.status is Status.ONLINE:
        return LoginResult(Outcome.ALREADY_ONLINE, "Déjà connecté.")
    if first.status is Status.OFFLINE:
        return LoginResult(Outcome.NO_PORTAL, "Pas de réseau.")
    if first.status is Status.UNKNOWN:
        return LoginResult(Outcome.NO_PORTAL, f"Portail CESI non détecté ({first.detail}).")

    magic, portal_url = first.magic, first.portal
    redir = probe_url
    log.info("Portail détecté : %s", portal_url)
    try:
        # 1. page de charte (arme la session côté FortiGate)
        r = session.get(f"{portal_url}/fgtauth?{magic}", timeout=TIMEOUT)
        page, page_url = r.text, r.url

        submitted_login = False
        for _ in range(3):
            forms = parse_forms(page)
            login_form = next((f for f in forms if _looks_like_login(f)), None)
            charter_form = next((f for f in forms if _looks_like_charter(f)), None)

            if login_form:
                data = {"4Tredir": redir, "magic": magic, **login_form.hidden_values()}
                data[login_form.username_field() or "username"] = username
                data[login_form.password_field()] = password
                target = _safe_action(page_url, login_form.action, portal_url)
                log.info("Envoi des identifiants au portail (%s)", target)
                r = session.post(target, data=data, timeout=TIMEOUT)
                submitted_login = True
                break

            if charter_form:
                data = {"4Tredir": redir, "magic": magic, **charter_form.hidden_values(), "answer": "1"}
                target = _safe_action(page_url, charter_form.action, portal_url)
                log.info("Acceptation de la charte")
                r = session.post(target, data=data, timeout=TIMEOUT)
                page, page_url = r.text, r.url
                continue

            break  # page non reconnue -> séquence de secours

        if not submitted_login:
            # Séquence de secours = exactement celle du script bash d'origine.
            log.info("Formulaires non reconnus, séquence de secours")
            base = f"{portal_url}/"
            session.post(base, data={"4Tredir": redir, "magic": magic, "answer": "1"}, timeout=TIMEOUT)
            r = session.post(
                base,
                data={"4Tredir": redir, "magic": magic, "username": username, "password": password},
                timeout=TIMEOUT,
            )
    except requests.exceptions.SSLError:
        return LoginResult(
            Outcome.TLS_ERROR,
            f"Certificat de {portal_url} non vérifié : connexion coupée AVANT l'envoi du mot de passe. "
            "Si c'est la première fois, clique sur « Vérifier le certificat du portail ». Sinon : "
            "certificat renouvelé ou possible interception.",
            portal_url,
        )
    except PortalError as exc:
        return LoginResult(Outcome.ERROR, str(exc), portal_url)
    except requests.RequestException as exc:
        return LoginResult(Outcome.ERROR, f"Erreur réseau : {type(exc).__name__}", portal_url)

    # Le portail renvoie-t-il de nouveau un formulaire de mot de passe ? -> refus.
    if any(_looks_like_login(f) for f in parse_forms(r.text)):
        return LoginResult(
            Outcome.AUTH_FAILED, "Identifiant ou mot de passe refusé par le portail.", portal_url
        )

    for _ in range(3):
        time.sleep(confirm_delay)
        if probe(session, probe_url, portal_hosts).status is Status.ONLINE:
            return LoginResult(Outcome.CONNECTED, "Connecté au portail CESI.", portal_url)
    return LoginResult(Outcome.ERROR, "Identifiants envoyés mais accès Internet non confirmé.", portal_url)
