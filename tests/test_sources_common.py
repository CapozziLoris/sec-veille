"""Briques communes : versions, normalisation, HTTP (nouvelles tentatives), débit, fusion."""
from __future__ import annotations

import pytest

from secveille.sources import _common as c
from sources_testkit import FakeNet, install


@pytest.mark.parametrize("text,versions,ranges", [
    ("vers:all/*", [], [c.make_range()]),
    ("all versions", [], [c.make_range()]),
    ("vers:intdot/<0.11.0", [], [c.make_range(end_excl="0.11.0")]),
    ("vers:semver/>=1.0.0|<2.0.0", [], [c.make_range(start_incl="1.0.0", end_excl="2.0.0")]),
    ("vers:semver/1.2.3|1.2.4", ["1.2.3", "1.2.4"], []),
    ("<=Firmware_6.62", [], [c.make_range(end_incl="6.62")]),
    ("< V2.9.4", [], [c.make_range(end_excl="V2.9.4")]),
    (">= 1.0 and < 2.0", [], [c.make_range(start_incl="1.0", end_excl="2.0")]),
    ("10.0.26100.0 <10.0.26100.34029", [], [c.make_range(start_incl="10.0.26100.0", end_excl="10.0.26100.34029")]),
    ("1.0.3 through 1.2.0", [], [c.make_range(start_incl="1.0.3", end_incl="1.2.0")]),
    ("prior to 3.1", [], [c.make_range(end_excl="3.1")]),
    ("2.0 and earlier", [], [c.make_range(end_incl="2.0")]),
    ("2.1 or later", [], [c.make_range(start_incl="2.1")]),
    ("V2.9", ["V2.9"], []),
    ("21H2", ["21H2"], []),
    ("9.1R14", ["9.1R14"], []),
    ("n/a", [], []),
    ("", [], []),
    (None, [], []),
    ("see vendor advisory for the full list of affected products", [], []),
])
def test_parse_version_spec(text, versions, ranges):
    assert c.parse_version_spec(text) == (versions, ranges)


def test_normalisation_vendor_product():
    assert c.norm_token("Windows Server 2022") == "windows_server_2022"
    assert c.norm_token("Réseau  Équipé") == "reseau_equipe"
    assert c.normalize_vendor("Mitsubishi Electric") == "mitsubishielectric"
    assert c.normalize_vendor("Siemens AG") == "siemens"
    assert c.normalize_vendor("Western Telematic Inc") == "wti"
    assert c.normalize_vendor("Microsoft") == "microsoft"
    assert c.normalize_vendor(None) is None
    assert c.normalize_product("SIMATIC S7-1500") == "simatic_s7-1500"


def test_parse_cpe():
    p = c.parse_cpe("cpe:2.3:o:siemens:simatic_s7-1500_firmware:2.9.4:*:*:*:*:*:*:*")
    assert p == {"part": "o", "vendor": "siemens", "product": "simatic_s7-1500_firmware",
                 "version": "2.9.4", "update": None}
    assert c.parse_cpe("cpe:2.3:a:vendor\\:x:prod:*:*:*:*:*:*:*:*")["vendor"] == "vendor:x"
    assert c.parse_cpe("cpe:/a:webmin:webmin:1.9")["version"] == "1.9"
    assert c.parse_cpe("n'importe quoi") is None


def test_dates():
    assert c.parse_euvd_date("Dec 17, 2026, 4:59:11 AM") == "2026-12-17T04:59:11Z"
    assert c.parse_euvd_date("Dec 8, 2026, 5:52:34 PM") == "2026-12-08T17:52:34Z"
    assert c.parse_euvd_date(None) is None
    assert c.to_iso("2024-05-01T10:00:00.123") == "2024-05-01T10:00:00Z"
    assert c.to_iso("2026-12-15T07:00:00.000000Z") == "2026-12-15T07:00:00Z"
    assert c.to_iso("2024-05-02") == "2024-05-02T00:00:00Z"


def test_http_get_user_agent_et_https_obligatoire(monkeypatch):
    net = FakeNet().add("exemple.test", b"ok")
    install(monkeypatch, net)
    assert c.http_get("https://exemple.test/a", params={"x": "a b"}) == b"ok"
    assert net.calls[0]["headers"]["User-Agent"].startswith("sec-veille/")
    assert net.calls[0]["url"].endswith("?x=a%20b")
    with pytest.raises(c.FetchError):
        c.http_get("http://exemple.test/clair")


def test_http_get_retente_deux_fois_puis_reussit(monkeypatch):
    state = {"n": 0}

    def flaky(url):
        state["n"] += 1
        return c.HttpError(503, url) if state["n"] < 3 else b"ok"

    net = FakeNet().add("exemple.test", flaky)
    sleeps = install(monkeypatch, net)
    assert c.http_get("https://exemple.test/") == b"ok"
    assert state["n"] == 3 and len(sleeps) == 2


def test_http_get_abandonne_apres_les_tentatives_et_ne_retente_pas_un_404(monkeypatch):
    net = FakeNet().add("down.test", c.NetworkError("coupé")).add("exemple.test", b"", 404)
    sleeps = install(monkeypatch, net)
    with pytest.raises(c.NetworkError):
        c.http_get("https://down.test/")
    assert len(net.urls("down.test")) == 3 and len(sleeps) == 2
    with pytest.raises(c.HttpError) as err:
        c.http_get("https://exemple.test/")
    assert err.value.status == 404 and len(net.urls("exemple.test")) == 1


def test_get_json_refuse_une_reponse_non_json(monkeypatch):
    install(monkeypatch, FakeNet().add("x.test", b"<html>"))
    with pytest.raises(c.FetchError):
        c.get_json("https://x.test/")


def test_rate_limiter_attend_la_fenetre(monkeypatch):
    sleeps = install(monkeypatch)
    limiter = c.RateLimiter(5, 30.0)
    for _ in range(5):
        limiter.wait()
    assert sleeps == []
    limiter.wait()  # 6e appel dans la même fenêtre de 30 s
    assert len(sleeps) == 1 and 29.0 < sleeps[0] <= 31.0


def test_merge_records_union_et_ou_logique():
    a = c.new_record("CVE-2024-1", "a", exploited={"kev_cisa": True}, cvss={"score": 5.0, "vector": None, "version": "3.1"},
                     affected=[{"vendor": "x", "product": "y", "versions": ["1"], "ranges": [], "text": "x y 1"}])
    b = c.new_record("CVE-2024-1", "b", exploited={"kev_enisa": True}, cvss={"score": 9.0, "vector": None, "version": "3.1"},
                     affected=[{"vendor": "x", "product": "y", "versions": ["2"], "ranges": [], "text": "x y 2"}],
                     mitigations=["m"])
    out = c.merge_records(a, b)
    assert out["exploited"] == {"kev_cisa": True, "kev_enisa": True}
    assert out["cvss"]["score"] == 9.0
    assert out["affected"][0]["versions"] == ["1", "2"] and out["mitigations"] == ["m"]
    assert out["source_ids"] == {"a": "CVE-2024-1", "b": "CVE-2024-1"}


def test_clean_message_sans_caracteres_exotiques():
    assert c.clean_message("l’ordinateur — refusé…") == "l'ordinateur - refusé..."
