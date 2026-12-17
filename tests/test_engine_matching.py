"""Rapprochement, pertinence A/B/C, fusion multi-sources, angles morts, absence de sources."""
from __future__ import annotations

import json

from engine_support import by_id, make_repo, run, write_feed
from secveille.engine.cpe import parse_cpe
from secveille.engine.feeds import merge_records
from secveille.engine.matching import component_identity


# ---------------------------------------------------------------- pertinence A, B, C

def test_relevance_a_version_in_range(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CVE-2024-0001::srv-it01::os"]
    assert f["relevance"] == "A"
    assert f["relevance_reason"] == "Version 2022 dans la plage [2019, 2023["


def test_relevance_a_exact_version_list_industrial_format(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CVE-2024-0006::hmi-ot02::firmware"]
    assert f["relevance"] == "A"
    assert "9.1R14" in f["relevance_reason"]


def test_version_outside_range_gives_no_finding(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    assert "CVE-2024-0005::srv-it01::os" not in ids     # 2022 n'est pas dans [2008, 2016[


def test_unknown_version_is_not_listed_but_counted_as_blind_spot(tmp_path):
    """Version inconnue sans exploitation connue : pas de détection (elles noieraient les priorités),
    mais un angle mort « unknown_version » qui compte les vulnérabilités à qualifier."""
    result = run(make_repo(tmp_path))
    assert "CVE-2024-0002::srv-it01::web" not in by_id(result)
    spot = next(s for s in result["blind_spots"]
                if (s["asset_id"], s["component_id"], s["kind"]) == ("srv-it01", "web", "unknown_version"))
    assert spot["count"] >= 1 and "CVE-2024-0002" in spot["vuln_ids"]
    assert "Relever la version" in spot["reason"]


def test_unknown_version_but_exploited_is_still_relevance_b(tmp_path):
    root = make_repo(tmp_path)
    write_feed(root, "kev-cisa", [{"id": "CVE-2024-0002", "exploited": {"kev_cisa": True}}])
    f = by_id(run(root))["CVE-2024-0002::srv-it01::web"]
    assert f["relevance"] == "B"
    assert "inconnue" in f["relevance_reason"]


def test_open_range_is_relevance_b_never_a(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CVE-2024-0007::sw-ot03::firmware"]
    assert f["relevance"] == "B"
    assert "ouverte" in f["relevance_reason"]


def test_product_without_version_data_is_relevance_c(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CVE-2024-0009::srv-it01::os"]
    assert f["relevance"] == "C"


def test_advisory_without_cve_is_relevance_c_by_product(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CERTFR-2024-AVI-0001::fw-edge::firmware"]
    assert f["relevance"] == "C"
    assert f["aliases"] == []


def test_advisory_without_cve_stays_c_even_with_version_data(tmp_path):
    root = make_repo(tmp_path)
    write_feed(root, "certfr", [{
        "id": "CERTFR-2024-AVI-0002", "aliases": [],
        "affected": [{"vendor": "microsoft", "product": "windows_server", "ranges": [{"start_incl": "2019", "end_excl": "2023"}]}],
    }])
    f = by_id(run(root))["CERTFR-2024-AVI-0002::srv-it01::os"]
    assert f["relevance"] == "C"


def test_kev_mention_without_version_does_not_hide_out_of_range(tmp_path):
    # CVE-2024-0005 : NVD dit [2008, 2016[, l'entrée KEV cite seulement le produit : pas de détection.
    result = run(make_repo(tmp_path))
    assert not [f for f in result["findings"] if f["vuln_id"] == "CVE-2024-0005"]


def test_component_identity_from_complete_cpe(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CVE-2024-0003::fw-edge::firmware"]
    assert f["relevance"] == "A"
    assert "7.0.5" in f["relevance_reason"]


def test_cpe_has_priority_over_vendor_product_version():
    ident = component_identity({
        "vendor": "x", "product": "y", "version": "1.0",
        "cpe": "cpe:2.3:a:acme:widget:2.5:*:*:*:*:*:*:*",
    })
    assert (ident.vendor, ident.product, ident.version) == ("acme", "widget", "2.5")


def test_cpe_wildcard_version_falls_back_to_component_version():
    ident = component_identity({"version": "3.1", "cpe": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"})
    assert ident.version == "3.1" and ident.known


def test_parse_cpe_variants():
    assert parse_cpe("cpe:2.3:o:siemens:simatic_s7-1500_firmware:2.9:*:*:*:*:*:*:*")["version"] == "2.9"
    assert parse_cpe("cpe:2.3:a:vendor:prod\\:uct:-:*:*:*:*:*:*:*")["product"] == "prod:uct"
    assert parse_cpe("cpe:/a:acme:widget:1.0")["product"] == "widget"
    assert parse_cpe("n'est pas un cpe") is None
    assert parse_cpe(None) is None


def test_vendor_product_normalization(tmp_path):
    root = make_repo(tmp_path)
    write_feed(root, "nvd", [{
        "id": "CVE-2024-7777", "cvss": {"score": 5.0},
        "affected": [{"vendor": "Siemens", "product": "SIMATIC S7-1500", "ranges": [{"end_excl": "V3.0"}]}],
    }])
    assert "CVE-2024-7777::plc-ot01::firmware" in by_id(run(root))


# ---------------------------------------------------------------- fusion multi-sources

def test_merge_by_cve_and_alias(tmp_path):
    result = run(make_repo(tmp_path))
    f = by_id(result)["CVE-2024-0004::plc-ot01::firmware"]
    assert f["aliases"] == ["ICSA-24-100-01"]
    assert f["cvss"] == 9.1                       # NVD d'abord, puis CISA ICS
    assert f["epss"] == 0.2                       # source EPSS
    assert f["title"] == "Siemens SIMATIC S7-1500 CPU"   # titre vide côté NVD : celui de l'avis ICS
    assert f["fixed_in"] == ["V2.9.4"]
    assert f["mitigations"] == ["Restreindre l'acces au port 102"]
    sources = {r["source"] for r in f["references"]}
    assert "cisa-ics" in sources


def test_advisory_with_several_cves_feeds_each_cve(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    other = ids["CVE-2024-0011::plc-ot01::firmware"]
    assert other["cvss"] == 7.0                   # seul l'avis ICS le connaît
    assert other["epss"] is None
    assert other["aliases"] == ["ICSA-24-100-01"]


def test_cvss_falls_back_to_cisa_ics_when_nvd_has_none():
    nvd = {"id": "CVE-2024-0001", "cvss": None, "affected": []}
    ics = {"id": "ICSA-1", "aliases": ["CVE-2024-0001"], "cvss": {"score": 6.5}, "affected": []}
    (group,) = merge_records([("nvd", nvd), ("cisa-ics", ics)])
    assert group.cvss == 6.5


def test_exploited_is_logical_or_across_sources():
    a = {"id": "CVE-2024-0002", "exploited": {"kev_cisa": True, "kev_enisa": False}}
    b = {"id": "CVE-2024-0002", "exploited": {"kev_enisa": True, "ransomware": True}}
    c = {"id": "CVE-2024-0002", "exploited": {}}
    (group,) = merge_records([("kev-cisa", a), ("kev-enisa", b), ("nvd", c)])
    assert (group.kev_cisa, group.kev_enisa, group.ransomware) == (True, True, True)


def test_kev_feed_record_without_exploited_key_counts_as_kev():
    (group,) = merge_records([("kev-enisa", {"id": "CVE-2024-0003"})])
    assert group.kev_enisa and not group.kev_cisa


def test_affected_union_and_case_insensitive_cve():
    a = {"id": "cve-2024-0004", "affected": [{"vendor": "a", "product": "p1", "versions": ["1"]}]}
    b = {"id": "CVE-2024-0004", "affected": [{"vendor": "a", "product": "p2", "versions": ["2"]}]}
    (group,) = merge_records([("nvd", a), ("euvd", b)])
    assert group.vuln_id == "CVE-2024-0004"
    assert set(group.index()) == {("a", "p1"), ("a", "p2")}


def test_kev_flags_reach_the_finding(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CVE-2024-0003::fw-edge::firmware"]
    assert f["kev"] == {"cisa": True, "enisa": False, "ransomware": True}
    assert f["epss"] == 0.97


def test_enisa_kev_reaches_the_finding(tmp_path):
    root = make_repo(tmp_path)
    write_feed(root, "kev-enisa", [{"id": "CVE-2024-0001", "exploited": {"kev_enisa": True}}])
    f = by_id(run(root))["CVE-2024-0001::srv-it01::os"]
    assert f["kev"]["enisa"] is True and f["kev"]["cisa"] is False


# ---------------------------------------------------------------- angles morts

def test_blind_spots_unidentified_empty_and_stale(tmp_path):
    result = run(make_repo(tmp_path))
    spots = {(s["asset_id"], s["component_id"], s["kind"]): s for s in result["blind_spots"]}
    assert ("blind-ot04", "firmware", "unidentified") in spots
    assert spots[("blind-ot04", "firmware", "unidentified")]["reason"] == "marque et version inconnues"
    assert ("empty-05", None, "no_components") in spots
    stale = spots[("srv-it01", "old", "stale")]
    assert "2025-01-01" in stale["reason"]
    assert len([s for s in result["blind_spots"] if s["kind"] != "unknown_version"]) == 3
    assert result["summary"]["blind_spots"] == len(result["blind_spots"])
    # un relevé récent n'est pas un angle mort
    assert ("srv-it01", "os", "stale") not in spots


def test_component_without_vendor_product_is_matched_with_nothing(tmp_path):
    result = run(make_repo(tmp_path))
    assert not [f for f in result["findings"] if f["asset_id"] == "blind-ot04"]


def test_stale_threshold_is_configurable_in_risk_yml(tmp_path):
    root = make_repo(tmp_path)
    risk = root / "config" / "risk.yml"
    risk.write_text(risk.read_text(encoding="utf-8") + "\nstale_inventory_days: 5\n", encoding="utf-8")
    result = run(root)
    stale = {(s["asset_id"], s["component_id"]) for s in result["blind_spots"] if s["kind"] == "stale"}
    assert ("srv-it01", "os") in stale          # observé le 2026-12-01, 16 jours avant la date fixée


# ---------------------------------------------------------------- absence de sources

def test_no_feeds_directory_no_detection_but_blind_spots_and_sources_state(tmp_path):
    root = make_repo(tmp_path, feeds=False)
    result = run(root)
    assert result["findings"] == []
    assert result["summary"]["total"] == 0
    assert result["summary"]["blind_spots"] == 3
    feeds = result["inputs"]["feeds"]
    assert set(feeds) == {"nvd", "kev-cisa", "epss"}        # sources activées de config/sources.yml, pas la désactivée
    assert all(s["ok"] is False and s["stale"] is True for s in feeds.values())
    assert (root / "data" / "findings.json").is_file()


def test_empty_feeds_directory(tmp_path):
    root = make_repo(tmp_path, feeds=False)
    (root / "data" / "feeds").mkdir(parents=True)
    assert run(root)["findings"] == []


def test_corrupt_feed_file_is_reported_not_fatal(tmp_path):
    root = make_repo(tmp_path)
    (root / "data" / "feeds" / "nvd.json").write_text("{ pas du json", encoding="utf-8")
    result = run(root)
    assert result["inputs"]["feeds"]["nvd"]["ok"] is False
    assert any("nvd" in w for w in result["inputs"]["warnings"])
    assert "CVE-2024-0001::srv-it01::os" not in by_id(result)
    assert "CVE-2024-0006::hmi-ot02::firmware" not in by_id(result)   # nvd absent : plus rien de ce côté


def test_feeds_state_in_inputs(tmp_path):
    feeds = run(make_repo(tmp_path))["inputs"]["feeds"]
    assert feeds["nvd"] == {
        "ok": True, "age_hours": 2.0, "stale": False,
        "fetched_at": "2026-12-17T08:00:00Z", "count": 9, "error": None,
    }
    assert feeds["epss"]["stale"] is True
    assert feeds["certfr"]["ok"] is False and "echec" in feeds["certfr"]["error"]


def test_state_recomputed_without_status_json(tmp_path):
    root = make_repo(tmp_path)
    (root / "data" / "feeds" / "status.json").unlink()
    feeds = run(root)["inputs"]["feeds"]
    assert feeds["nvd"]["age_hours"] == 2.0 and feeds["nvd"]["stale"] is False
    assert feeds["epss"]["age_hours"] == 34.0 and feeds["epss"]["stale"] is False   # limite 72 h dans sources.yml


def test_malformed_records_are_skipped(tmp_path):
    root = make_repo(tmp_path)
    feed = root / "data" / "feeds" / "nvd.json"
    data = json.loads(feed.read_text(encoding="utf-8"))
    data["records"] = ["texte", {"titre": "sans id"}, 12] + data["records"]
    feed.write_text(json.dumps(data), encoding="utf-8")
    result = run(root)
    assert "CVE-2024-0001::srv-it01::os" in by_id(result)
