"""Outils communs aux tests du paquet secveille.sources (aucun accès réseau).

Pas de conftest.py : les tests importent ce module directement.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from secveille.sources import _common as c

FIXTURES = Path(__file__).parent / "fixtures" / "feeds"
NOW = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def fixture_json(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeNet:
    """Transport HTTP simulé : routes évaluées dans l'ordre, première correspondance."""

    def __init__(self) -> None:
        self.routes: list[tuple[Callable[[str], bool], Any, int]] = []
        self.calls: list[dict[str, Any]] = []

    def add(self, match: str | Callable[[str], bool], body: Any, status: int = 200) -> "FakeNet":
        pred = (lambda url, m=match: m in url) if isinstance(match, str) else match
        self.routes.append((pred, body, status))
        return self

    def __call__(self, url: str, headers: dict[str, str], timeout: float) -> bytes:
        self.calls.append({"url": url, "headers": dict(headers), "timeout": timeout})
        for pred, body, status in self.routes:
            if not pred(url):
                continue
            if callable(body):
                body = body(url)
            if isinstance(body, Exception):
                raise body
            if status != 200:
                raise c.HttpError(status, url, "simulé", {})
            if isinstance(body, bytes):
                return body
            if isinstance(body, str):
                return body.encode("utf-8")
            return json.dumps(body).encode("utf-8")
        raise c.HttpError(404, url, "aucune route de test")

    def urls(self, part: str = "") -> list[str]:
        return [x["url"] for x in self.calls if part in x["url"]]


def install(monkeypatch: Any, net: FakeNet | None = None, now: datetime = NOW) -> list[float]:
    """Remplace transport, horloge et attentes. Retourne la liste des attentes demandées."""
    sleeps: list[float] = []
    clock = {"t": 0.0}

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["t"] += seconds

    monkeypatch.setattr(c, "_sleep", fake_sleep)
    monkeypatch.setattr(c, "_monotonic", lambda: clock["t"])
    monkeypatch.setattr(c, "_now", lambda: now)
    if net is not None:
        monkeypatch.setattr(c, "_transport", net)
    return sleeps


SOURCES_YML = """\
schema_version: 1
sources:
  - id: kev-cisa
    kind: kev
    enabled: true
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    refresh_hours: 12
    stale_after_hours: 48
  - id: kev-enisa
    kind: kev
    enabled: true
    url: "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"
    refresh_hours: 12
    stale_after_hours: 48
  - id: nvd
    kind: nvd
    enabled: true
    url: "https://services.nvd.nist.gov/rest/json/cves/2.0"
    refresh_hours: 6
    stale_after_hours: 36
    api_key_env: NVD_API_KEY
  - id: cisa-ics
    kind: csaf
    enabled: true
    url: "https://github.com/cisagov/CSAF"
    refresh_hours: 12
    stale_after_hours: 72
  - id: certfr
    kind: rss
    enabled: true
    urls:
      - "https://cert.cyber.gouv.fr/alerte/feed/"
      - "https://cert.cyber.gouv.fr/avis/feed/"
    refresh_hours: 6
    stale_after_hours: 36
  - id: epss
    kind: epss
    enabled: true
    url: "https://api.first.org/data/v1/epss"
    refresh_hours: 24
    stale_after_hours: 72
  - id: csaf-siemens
    kind: csaf
    enabled: false
    url: ""
"""

ASSETS_YML = """\
assets:
  - id: srv-a
    name: "Serveur A"
    site: paris-1
    kind: server
    criticality: 3
    patchable: true
    components:
      - { id: os, type: os, vendor: microsoft, product: windows_server, version: null, source: docs, confidence: assumed }
      - { id: siem, type: application, vendor: elastic, product: elasticsearch, version: "7.17.0", source: docs, confidence: declared }
      - { id: fw, type: firmware, vendor: null, product: null, version: null, source: docs, confidence: assumed }
  - id: srv-b
    name: "Serveur B"
    site: paris-1
    kind: server
    criticality: 3
    patchable: true
    components:
      - { id: web, type: application, vendor: webmin, product: webmin, version: null, source: docs, confidence: assumed }
"""


def make_root(tmp_path: Path, sources_yml: str = SOURCES_YML, assets_yml: str = ASSETS_YML) -> Path:
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config" / "sources.yml").write_text(sources_yml, encoding="utf-8")
    (tmp_path / "inventory" / "assets").mkdir(parents=True, exist_ok=True)
    (tmp_path / "inventory" / "assets" / "paris-1.yml").write_text(assets_yml, encoding="utf-8")
    return tmp_path


def full_net() -> FakeNet:
    """Un faux Internet complet servi par les jeux de test réels de tests/fixtures/feeds/."""
    net = FakeNet()
    net.add("known_exploited_vulnerabilities", fixture_bytes("kev-cisa.json"))
    net.add("euvdservices.enisa.europa.eu", fixture_bytes("euvd-search.json"))
    net.add("services.nvd.nist.gov", lambda url: fixture_bytes(
        "nvd-webmin.json" if "webmin" in url else
        "nvd-elasticsearch.json" if "elasticsearch" in url else "nvd-cve-2024-3400.json"))
    net.add("cisa-csaf-ot-feed-tlp-white.json", fixture_bytes("csaf-rolie-feed.json"))
    net.add("icsa-26-349-02.json", fixture_bytes("csaf-icsa-26-349-02.json"))
    net.add("icsa-26-349-18.json", fixture_bytes("csaf-icsa-26-349-18.json"))
    net.add("icsa-25-035-01.json", fixture_bytes("csaf-icsa-25-035-01.json"))
    net.add("cert.cyber.gouv.fr/avis", fixture_bytes("certfr-avis.xml"))
    net.add("cert.cyber.gouv.fr/alerte", fixture_bytes("certfr-alertes.xml"))
    net.add("api.first.org", fixture_bytes("epss.json"))
    return net
