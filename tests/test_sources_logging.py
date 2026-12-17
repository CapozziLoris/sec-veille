"""Journalisation : niveaux, loggers par source, causes réseau lisibles, aucun secret dans les logs."""
from __future__ import annotations

import logging
import socket
import ssl
import urllib.error
from datetime import timedelta

from secveille import sources
from secveille.sources import _common as c
from sources_testkit import NOW, FakeNet, SOURCES_YML, full_net, install, make_root

SECRETS = ("cle-nvd-secrete-123", "motdepasse-proxy", "mdp-dans-url", "jeton-dans-url")


def test_safe_url_masque_identifiants_et_parametres_sensibles():
    out = c.safe_url("https://bob:mdp-dans-url@x.test:8443/api?apiKey=jeton-dans-url&cve=CVE-2024-1&token=abc")
    assert "bob" not in out and "mdp-dans-url" not in out and "jeton-dans-url" not in out and "abc" not in out
    assert "x.test:8443/api" in out and "cve=CVE-2024-1" in out and "apiKey=%2A%2A%2A" in out.replace("***", "%2A%2A%2A")
    assert len(c.safe_url("https://x.test/" + "a" * 500)) <= 220


def test_proxy_nom_d_hote_seulement(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://bob:motdepasse-proxy@proxy.local:3128")
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    desc = c.describe_proxy()
    assert "proxy.local" in desc and "motdepasse-proxy" not in desc and "bob" not in desc


def test_causes_reseau_lisibles():
    assert "DNS" in c.describe_exc(urllib.error.URLError(socket.gaierror(11001, "getaddrinfo failed")))
    assert "délai dépassé" in c.describe_exc(urllib.error.URLError(socket.timeout("timed out")))
    assert "refusée" in c.describe_exc(urllib.error.URLError(ConnectionRefusedError()))
    assert "certificat" in c.describe_exc(urllib.error.URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED")))
    assert "407" in str(c.HttpError(407, "https://x.test/")) and "proxy" in str(c.HttpError(407, "https://x.test/"))
    assert "limite de débit" in str(c.HttpError(429, "https://x.test/"))
    assert "accès refusé" in str(c.HttpError(403, "https://x.test/"))


def test_niveaux_et_loggers_par_source(tmp_path, monkeypatch, caplog):
    root = make_root(tmp_path)
    install(monkeypatch, full_net(), NOW)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    caplog.set_level(logging.DEBUG, logger="secveille.sources")
    sources.fetch_all(root)
    names = {r.name for r in caplog.records}
    assert {"secveille.sources.nvd", "secveille.sources.kev-cisa", "secveille.sources.cisa-ics",
            "secveille.sources.certfr", "secveille.sources.epss", "secveille.sources"} <= names
    info = [r.getMessage() for r in caplog.records if r.name == "secveille.sources.nvd" and r.levelno == logging.INFO]
    assert any(m.startswith("Début") for m in info) and any(m.startswith("Fin : OK") for m in info)
    debug = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
    assert any(m.startswith("GET https://services.nvd.nist.gov") and "200" in m and "octets" in m and "tentative 1/3" in m
               for m in debug)
    assert any("Cache : absent" in m for m in debug)
    assert any("Clé API NVD absente" in m for m in debug)
    assert any("Proxy sortant" in m for m in debug)
    # second passage : décision de cache journalisée
    caplog.clear()
    install(monkeypatch, full_net(), NOW + timedelta(hours=2))
    sources.fetch_all(root)
    assert any("Cache utilisé" in r.getMessage() and r.levelno == logging.INFO for r in caplog.records)
    assert any("refresh_hours" in r.getMessage() and r.levelno == logging.DEBUG for r in caplog.records)


def test_echec_journalise_en_error_avec_cause(tmp_path, monkeypatch, caplog):
    root = make_root(tmp_path)
    net = FakeNet().add("known_exploited", c.NetworkError("réseau injoignable : délai dépassé"))
    sleeps = install(monkeypatch, net, NOW)
    caplog.set_level(logging.DEBUG, logger="secveille.sources")
    sources.fetch_all(root, only=["kev-cisa"])
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR and r.name == "secveille.sources.kev-cisa"]
    assert any("délai dépassé" in r.getMessage() for r in errors)
    assert any(r.levelno == logging.WARNING and "Tentative 1/3" in r.getMessage() for r in caplog.records)
    assert len(sleeps) == 2


def test_erreur_inattendue_avec_trace(tmp_path, monkeypatch, caplog):
    root = make_root(tmp_path)
    install(monkeypatch, FakeNet().add("known_exploited", {"vulnerabilities": [{"cveID": "CVE-2024-1", "vendorProject": {}}]}), NOW)
    monkeypatch.setattr("secveille.sources.kev.convert_cisa_kev", lambda item: 1 / 0)
    caplog.set_level(logging.DEBUG, logger="secveille.sources")
    sources.fetch_all(root, only=["kev-cisa"])
    assert any(r.exc_info for r in caplog.records if r.levelno == logging.ERROR)


def test_aucun_secret_dans_les_logs(tmp_path, monkeypatch, caplog):
    yml = SOURCES_YML.replace("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                              "https://user:mdp-dans-url@www.cisa.gov/known_exploited_vulnerabilities.json?apiKey=jeton-dans-url")
    root = make_root(tmp_path, sources_yml=yml)
    monkeypatch.setenv("NVD_API_KEY", "cle-nvd-secrete-123")
    monkeypatch.setenv("HTTPS_PROXY", "http://bob:motdepasse-proxy@proxy.local:3128")
    net = full_net()
    net.routes.insert(0, (lambda u: "euvdservices" in u, b"", 407))  # un échec pour exercer les chemins d'erreur
    install(monkeypatch, net, NOW)
    caplog.set_level(logging.DEBUG, logger="secveille.sources")
    status = sources.fetch_all(root)
    assert any(x["headers"].get("apiKey") == "cle-nvd-secrete-123" for x in net.calls)  # la clé part bien en en-tête
    text = caplog.text + repr([r.args for r in caplog.records]) + repr([str(r.exc_info) for r in caplog.records])
    text += repr(status)
    for secret in SECRETS:
        assert secret not in text, secret
    assert "proxy.local" in caplog.text and "www.cisa.gov" in caplog.text
