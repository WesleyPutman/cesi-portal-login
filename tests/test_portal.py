"""Tests du scénario de portail, avec un FortiGate simulé par `responses`."""

import pytest
import requests
import responses

from cesi_portal import portal
from cesi_portal.portal import Outcome, Status

PORTAL = "https://lan.viacesi.fr:1003"
WIFI = "https://wifi.viacesi.fr:1003"
HOSTS = ["lan.viacesi.fr", "wifi.viacesi.fr"]
PROBE = "http://connectivitycheck.gstatic.com/generate_204"
MAGIC = "0a1b2c3d4e5f6a7b"

CHARTER = f"""<html><form action="/" method="post">
<input type="hidden" name="4Tredir" value="{PROBE}">
<input type="hidden" name="magic" value="{MAGIC}">
<input type="hidden" name="answer" value="0">
<input type="submit" value="Accepter"></form></html>"""

LOGIN = f"""<html><form action="/" method="post">
<input type="hidden" name="4Tredir" value="{PROBE}">
<input type="hidden" name="magic" value="{MAGIC}">
<input type="text" name="username"><input type="password" name="password">
</form></html>"""


def captive(rsps, count=1):
    for _ in range(count):
        rsps.get(PROBE, status=303, headers={"Location": f"{PORTAL}/fgtauth?{MAGIC}"})


@pytest.fixture
def session():
    return requests.Session()


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(portal.time, "sleep", lambda s: None)


# ------------------------------------------------------------------ sonde -- #
@responses.activate
def test_probe_online(session):
    responses.get(PROBE, status=204)
    assert portal.probe(session, PROBE, HOSTS).status is Status.ONLINE


@responses.activate
def test_probe_captive_from_location(session):
    captive(responses)
    r = portal.probe(session, PROBE, HOSTS)
    assert r.status is Status.CAPTIVE and r.magic == MAGIC and r.portal == PORTAL


@responses.activate
def test_probe_wifi_portal_detected(session):
    """Le Wi-Fi « CESI Hotspot » redirige vers wifi.viacesi.fr (constaté le 27/11/2026)."""
    responses.get(PROBE, status=303, headers={"Location": f"{WIFI}/fgtauth?{MAGIC}"})
    r = portal.probe(session, PROBE, HOSTS)
    assert r.status is Status.CAPTIVE and r.portal == WIFI


@responses.activate
def test_probe_http_portal_refused(session):
    """Un portail CESI en HTTP (mot de passe en clair) est refusé."""
    responses.get(PROBE, status=303, headers={"Location": f"http://wifi.viacesi.fr:1000/fgtauth?{MAGIC}"})
    assert portal.probe(session, PROBE, HOSTS).status is Status.UNKNOWN


@responses.activate
def test_probe_captive_from_body(session):
    responses.get(PROBE, status=200, body=f'<script>window.location="{PORTAL}/fgtauth?{MAGIC}"</script>')
    assert portal.probe(session, PROBE, HOSTS).magic == MAGIC


@responses.activate
def test_probe_other_fortigate_is_ignored(session):
    """Un portail FortiGate d'un autre réseau ne doit PAS recevoir nos identifiants."""
    responses.get(PROBE, status=303, headers={"Location": f"https://evil.example:1003/fgtauth?{MAGIC}"})
    assert portal.probe(session, PROBE, HOSTS).status is Status.UNKNOWN


@responses.activate
def test_probe_offline(session):
    responses.get(PROBE, body=requests.ConnectionError())
    assert portal.probe(session, PROBE, HOSTS).status is Status.OFFLINE


@responses.activate
def test_probe_other_captive_portal(session):
    responses.get(PROBE, status=302, headers={"Location": "http://hotel-wifi.example/login"})
    assert portal.probe(session, PROBE, HOSTS).status is Status.UNKNOWN


# ------------------------------------------------------------------ login -- #
@responses.activate
def test_full_flow_charter_then_login(session):
    captive(responses)
    responses.get(f"{PORTAL}/fgtauth?{MAGIC}", body=CHARTER)
    responses.get(PROBE, status=204)
    calls = []

    def fortigate(request):
        if "answer=1" in request.body:  # acceptation de la charte -> page de login
            return (200, {}, LOGIN)
        calls.append(request.body)  # identifiants -> page de succès
        return (200, {}, "<html>keepalive</html>")

    responses.add_callback(responses.POST, f"{PORTAL}/", callback=fortigate)

    res = portal.login(session, HOSTS, PROBE, "jean.dupont@viacesi.fr", "s3cr3t&=")
    assert res.outcome is Outcome.CONNECTED
    assert len(calls) == 1
    assert "username=jean.dupont%40viacesi.fr" in calls[0]
    assert "password=s3cr3t%26%3D" in calls[0]  # bien encodé
    assert f"magic={MAGIC}" in calls[0]


@responses.activate
def test_wrong_password_is_reported_not_retried(session):
    captive(responses)
    responses.get(f"{PORTAL}/fgtauth?{MAGIC}", body=LOGIN)
    responses.post(f"{PORTAL}/", body=LOGIN.replace("<form", "<p>Authentication failed</p><form"))
    res = portal.login(session, HOSTS, PROBE, "u", "bad")
    assert res.outcome is Outcome.AUTH_FAILED


@responses.activate
def test_already_online(session):
    responses.get(PROBE, status=204)
    assert portal.login(session, HOSTS, PROBE, "u", "p").outcome is Outcome.ALREADY_ONLINE


@responses.activate
def test_form_action_outside_portal_aborts(session):
    """Si la page demande d'envoyer le mot de passe ailleurs, on refuse."""
    captive(responses)
    evil = LOGIN.replace('action="/"', 'action="https://evil.example/steal"')
    responses.get(f"{PORTAL}/fgtauth?{MAGIC}", body=evil)
    res = portal.login(session, HOSTS, PROBE, "u", "p")
    assert res.outcome is Outcome.ERROR
    assert all("evil.example" not in c.request.url for c in responses.calls)


@responses.activate
def test_http_downgrade_action_aborts(session):
    captive(responses)
    downgrade = LOGIN.replace('action="/"', 'action="http://lan.viacesi.fr:1003/"')
    responses.get(f"{PORTAL}/fgtauth?{MAGIC}", body=downgrade)
    assert portal.login(session, HOSTS, PROBE, "u", "p").outcome is Outcome.ERROR


@responses.activate
def test_fallback_sequence_when_forms_unknown(session):
    captive(responses)
    responses.get(f"{PORTAL}/fgtauth?{MAGIC}", body="<html>page inconnue</html>")
    responses.post(f"{PORTAL}/", body="ok")
    responses.post(f"{PORTAL}/", body="ok")
    responses.get(PROBE, status=204)
    res = portal.login(session, HOSTS, PROBE, "u", "p")
    assert res.outcome is Outcome.CONNECTED
    posts = [c.request.body for c in responses.calls if c.request.method == "POST"]
    assert "answer=1" in posts[0] and "password=p" in posts[1]


@responses.activate
def test_tls_error_reported(session):
    captive(responses)
    responses.get(f"{PORTAL}/fgtauth?{MAGIC}", body=requests.exceptions.SSLError("bad cert"))
    assert portal.login(session, HOSTS, PROBE, "u", "p").outcome is Outcome.TLS_ERROR


def test_parse_forms():
    forms = portal.parse_forms(LOGIN)
    assert len(forms) == 1
    f = forms[0]
    assert f.password_field() == "password"
    assert f.username_field() == "username"
    assert f.hidden_values()["magic"] == MAGIC


@responses.activate
def test_full_flow_on_wifi_portal(session):
    responses.get(PROBE, status=303, headers={"Location": f"{WIFI}/fgtauth?{MAGIC}"})
    responses.get(f"{WIFI}/fgtauth?{MAGIC}", body=LOGIN)
    login_post = responses.post(f"{WIFI}/", body="<html>ok</html>")
    responses.get(PROBE, status=204)
    res = portal.login(session, HOSTS, PROBE, "u", "p")
    assert res.outcome is Outcome.CONNECTED and res.portal == WIFI
    assert login_post.call_count == 1
