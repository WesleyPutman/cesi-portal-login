"""Tests de l'épinglage de certificat contre un vrai serveur HTTPS local."""

import hashlib
import http.server
import ssl
import threading

import pytest
import requests
import trustme

from cesi_portal import tls


@pytest.fixture(scope="module")
def https_server():
    ca = trustme.CA()  # autorité inconnue du système = comme un FortiGate auto-signé
    cert = ca.issue_cert("localhost", "127.0.0.1")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert.configure_cert(ctx)

    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            received.append(self.rfile.read(length))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # le client coupe volontairement la poignée de main (mauvaise empreinte)

    srv = Server(("127.0.0.1", 0), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    der = ssl.PEM_cert_to_DER_cert(cert.cert_chain_pems[0].bytes().decode())
    url = f"https://localhost:{srv.server_address[1]}"
    yield url, hashlib.sha256(der).hexdigest(), received
    srv.shutdown()


def test_unknown_ca_is_rejected_without_pin(https_server):
    url, _, received = https_server
    before = len(received)
    with pytest.raises(requests.exceptions.SSLError):
        tls.make_session().post(url + "/", data={"password": "x"}, timeout=5)
    assert len(received) == before  # rien n'est parti


def test_correct_pin_is_accepted(https_server):
    url, fp, received = https_server
    r = tls.make_session({tls.origin_key(url): fp}).post(url + "/", data={"password": "ok"}, timeout=5)
    assert r.status_code == 200
    assert received[-1] == b"password=ok"


def test_wrong_pin_is_rejected_before_sending(https_server):
    url, fp, received = https_server
    wrong = ("0" if fp[0] != "0" else "1") + fp[1:]
    before = len(received)
    with pytest.raises(requests.exceptions.SSLError):
        tls.make_session({tls.origin_key(url): wrong}).post(url + "/", data={"password": "leak"}, timeout=5)
    assert len(received) == before


def test_fetch_fingerprint_matches(https_server):
    url, fp, _ = https_server
    assert tls.fetch_fingerprint(url) == fp
    assert tls.is_publicly_trusted(url) is False


def test_fingerprint_format():
    fp = "ab" * 32
    assert tls.normalize_fingerprint(tls.pretty_fingerprint(fp)) == fp
    with pytest.raises(ValueError):
        tls.normalize_fingerprint("abc")


def test_http_portal_refused():
    with pytest.raises(ValueError):
        tls.host_port("http://lan.viacesi.fr:1003")
