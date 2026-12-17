"""Joker `*` dans le produit de l'inventaire, et relance du NVD quand l'inventaire change."""
from __future__ import annotations

import json

import yaml

from engine_support import by_id, make_repo, run, write_feed
from secveille.sources import _nvd_inventory_changed

PLC = {
    "id": "wild-plc", "name": "Automate (joker)", "site": "s-it", "kind": "plc", "role": "essai",
    "interfaces": [], "criticality": 5, "patchable": False,
    "components": [{"id": "firmware", "type": "firmware", "vendor": "siemens", "product": "simatic_s7-1500*",
                    "version": "V2.9", "source": "manual", "confidence": "declared"}],
}


def _first_site(root) -> str:
    data = yaml.safe_load((root / "inventory" / "sites.yml").read_text(encoding="utf-8"))
    return data["sites"][0]["id"]


def _add_plc(root, product: str = "simatic_s7-1500*") -> None:
    plc = json.loads(json.dumps(PLC))
    plc["site"] = _first_site(root)
    plc["components"][0]["product"] = product
    (root / "inventory" / "assets" / "zz-wild.yml").write_text(yaml.safe_dump({"assets": [plc]}), encoding="utf-8")


def _feed_two_models(root) -> None:
    rng = [{"start_incl": None, "start_excl": None, "end_incl": None, "end_excl": "3.0"}]
    write_feed(root, "cisa-ics", [{
        "id": "CVE-2024-0500",
        "affected": [
            {"vendor": "siemens", "product": "simatic_s7-1500_cpu_1511-1_pn", "ranges": rng},
            {"vendor": "siemens", "product": "simatic_s7-1500_cpu_1518-4_pn", "ranges": rng},
            {"vendor": "siemens", "product": "simatic_s7-300", "ranges": rng},
        ],
    }])


def test_wildcard_product_matches_the_family_and_only_once(tmp_path):
    root = make_repo(tmp_path)
    _add_plc(root)
    _feed_two_models(root)
    ids = by_id(run(root))
    finding = ids["CVE-2024-0500::wild-plc::firmware"]
    assert finding["relevance"] == "A"                       # V2.9 est avant 3.0
    assert "produit de l'avis" in finding["relevance_reason"]
    assert [i for i in ids if i.startswith("CVE-2024-0500::wild-plc")] == ["CVE-2024-0500::wild-plc::firmware"]


def test_wildcard_does_not_match_another_family(tmp_path):
    root = make_repo(tmp_path)
    _add_plc(root, product="simatic_s7-1200*")
    _feed_two_models(root)
    assert "CVE-2024-0500::wild-plc::firmware" not in by_id(run(root))


def test_exact_product_does_not_match_a_longer_model_name(tmp_path):
    root = make_repo(tmp_path)
    _add_plc(root, product="simatic_s7-1500")
    _feed_two_models(root)
    assert "CVE-2024-0500::wild-plc::firmware" not in by_id(run(root))


def test_nvd_is_requeried_when_the_inventory_gains_a_product(tmp_path):
    root = make_repo(tmp_path)
    cache = {"ok": True, "meta": {"units": {}}}
    # le cache ne connaît aucune unité : tout produit identifié de l'inventaire est « nouveau »
    assert _nvd_inventory_changed(root, cache) is True
    # cache qui connaît toutes les unités : rien à relancer
    from secveille.sources import nvd
    units = {u["key"]: {} for u in nvd.load_targets(root)}
    assert _nvd_inventory_changed(root, {"ok": True, "meta": {"units": units}}) is False
    # un produit avec joker n'est jamais interrogé sur le NVD
    _add_plc(root)
    assert _nvd_inventory_changed(root, {"ok": True, "meta": {"units": units}}) is False
