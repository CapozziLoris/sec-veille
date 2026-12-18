"""Acteurs, actions, remédiation, first_seen, sortie, et données réelles du dépôt."""
from __future__ import annotations

import json
import shutil
from datetime import timedelta
from pathlib import Path

import yaml

from engine_support import NOW, REPO_ROOT, by_id, make_repo, run, write_feed
from secveille.engine import analyze

PLC = "CVE-2024-0004::plc-ot01::firmware"
FW = "CVE-2024-0003::fw-edge::firmware"
SRV = "CVE-2024-0001::srv-it01::os"


def actor_ids(finding):
    return {a["id"] for a in finding["actors"]}


# ---------------------------------------------------------------- acteurs : les 4 règles

def test_actor_rule1_exploited_cve(tmp_path):
    f = by_id(run(make_repo(tmp_path)))[PLC]
    entry = next(a for a in f["actors"] if a["id"] == "a-cve")
    assert entry["status"] == "validated"
    assert "CVE exploitée" in entry["reason"]
    # l'autre CVE du même avis (CVE-2024-0011) n'est pas dans exploited_cves de a-cve
    other = by_id(run(make_repo(tmp_path / "bis")))["CVE-2024-0011::plc-ot01::firmware"]
    assert "a-cve" not in actor_ids(other)


def test_actor_rule2_targeted_product_case_insensitive(tmp_path):
    f = by_id(run(make_repo(tmp_path)))[FW]
    entry = next(a for a in f["actors"] if a["id"] == "a-prod")
    assert entry["status"] == "draft"            # compte, mais marqué à valider
    assert "fortinet:fortios" in entry["reason"]
    assert "a-prod" not in actor_ids(by_id(run(make_repo(tmp_path / "bis")))[SRV])


def test_actor_rule3_asset_kind_with_firmware_or_kev(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    assert "a-kind" in actor_ids(ids[PLC])           # kind plc et composant firmware
    assert "a-kind" not in actor_ids(ids[FW])        # kind firewall : non ciblé


def test_actor_rule3_non_firmware_component_needs_kev(tmp_path):
    root = make_repo(tmp_path)
    actors = root / "cti" / "actors.yml"
    data = yaml.safe_load(actors.read_text(encoding="utf-8"))
    data["actors"].append({
        "id": "a-srv", "name": "Cible serveurs", "type": "etatique", "status": "draft", "likelihood": 2,
        "targets": {"asset_kinds": ["server"]}, "vectors": [], "exploited_cves": [],
    })
    actors.write_text(yaml.safe_dump(data), encoding="utf-8")
    write_feed(root, "kev-enisa", [{"id": "CVE-2024-0008", "exploited": {"kev_enisa": True}}])
    ids = by_id(run(root))
    assert "a-srv" in actor_ids(ids["CVE-2024-0008::srv-it01::old"])      # KEV, composant application
    assert "a-srv" not in actor_ids(ids[SRV])                              # ni KEV ni firmware


def test_actor_rule4_reachable_remote_access_and_relevance_a_or_kev(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    assert "a-remote" in actor_ids(ids[FW])                                # exposé sur Internet, A
    assert "a-remote" in actor_ids(ids[SRV])                               # joignable depuis z-inet, A
    assert "CVE-2024-0002::srv-it01::web" not in ids                         # B sans KEV, version inconnue : pas de détection
    assert "a-remote" not in actor_ids(ids["CVE-2024-0006::hmi-ot02::firmware"])  # ni exposé ni joignable


def test_actor_rule4_kev_is_enough_without_relevance_a(tmp_path):
    root = make_repo(tmp_path)
    write_feed(root, "kev-enisa", [{"id": "CVE-2024-0002", "exploited": {"kev_enisa": True}}])
    f = by_id(run(root))["CVE-2024-0002::srv-it01::web"]
    assert f["relevance"] == "B" and "a-remote" in actor_ids(f)


def test_actor_without_matching_rule_is_never_attached(tmp_path):
    for f in run(make_repo(tmp_path))["findings"]:
        assert "a-none" not in actor_ids(f)


def test_actors_score_uses_highest_likelihood(tmp_path):
    f = by_id(run(make_repo(tmp_path)))[FW]
    assert actor_ids(f) == {"a-prod", "a-remote"}
    assert f["score_detail"]["actors"] == 10         # max(4, 3) = 4, puis 4 x 2.5 = 10 (cap 10 atteint exactement ; avec 3 on aurait 7.5)


# ---------------------------------------------------------------- contexte, action, politique

def test_context_it_ot_from_zone_domains_and_site_fallback(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    assert ids[SRV]["context"] == "it"
    assert ids[PLC]["context"] == "ot"
    assert ids["CVE-2024-0006::hmi-ot02::firmware"]["context"] == "ot"
    # sw-ot03 n'a aucune interface décrite : il prend le contexte de son site, entièrement OT
    assert ids["CVE-2024-0007::sw-ot03::firmware"]["context"] == "ot"


def test_patchable_false_means_compensate(tmp_path):
    f = by_id(run(make_repo(tmp_path)))[PLC]
    assert f["relevance"] == "A" and f["action"] == "compensate"
    text = f["action_text"]
    for word in ("segmentation", "filtrage strict", "correctif virtuel", "supervision", "arrêt"):
        assert word in text
    assert "V2.9.4" in text                          # version corrigée annoncée


def test_ot_patchable_unknown_means_maintenance_window(tmp_path):
    f = by_id(run(make_repo(tmp_path)))["CVE-2024-0006::hmi-ot02::firmware"]
    assert f["action"] == "maintenance_window"
    for word in ("éditeur", "banc", "fenêtre", "retour arrière"):
        assert word in f["action_text"]


def test_it_means_patch_with_sla(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    assert ids[SRV]["action"] == "patch" and ids[SRV]["target_days"] == 90          # moyenne
    assert ids[FW]["action"] == "patch" and ids[FW]["target_days"] == 7             # critique, patchable unknown
    assert "7 jours" in ids[FW]["action_text"]


def test_relevance_b_and_c_mean_investigate(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    sw = ids["CVE-2024-0007::sw-ot03::firmware"]
    assert sw["action"] == "investigate" and "Confirmer la version" in sw["action_text"]
    assert ids["CVE-2024-0009::srv-it01::os"]["action"] == "investigate"
    assert ids["CVE-2024-0007::sw-ot03::firmware"]["action"] == "investigate"


def test_ot_policy_has_no_target_days_and_it_policy_does(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    assert ids[PLC]["priority"] == "elevee" and ids[PLC]["target_days"] is None     # OT : pas de délai de patch
    assert "Politique : Prochaine fenêtre de maintenance" in ids[PLC]["action_text"]
    assert ids[SRV]["target_days"] == 90


def test_target_days_follow_risk_yml(tmp_path):
    root = make_repo(tmp_path)
    risk = root / "config" / "risk.yml"
    data = yaml.safe_load(risk.read_text(encoding="utf-8"))
    data["remediation_policy"]["it"]["moyenne"]["target_days"] = 45
    data["ot_domains"] = []          # plus aucune zone OT : tout devient IT
    risk.write_text(yaml.safe_dump(data), encoding="utf-8")
    ids = by_id(run(root))
    assert ids[SRV]["target_days"] == 45
    assert ids[PLC]["context"] == "it"


# ---------------------------------------------------------------- remédiation

def test_remediation_status_and_details(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    assert ids[SRV]["status"] == "planned"
    assert ids[SRV]["status_detail"] == {"owner": "alice", "due": "2026-12-30", "note": "Patch au prochain cycle", "updated": "2026-12-10"}
    assert ids[PLC]["status"] == "patched"
    assert ids[PLC]["status_detail"]["owner"] == "bob"
    assert ids[FW]["status"] == "open"
    assert ids[FW]["status_detail"] == {"owner": None, "due": None, "note": None, "updated": None}


def test_patched_finding_stays_visible_but_is_not_to_review(tmp_path):
    result = run(make_repo(tmp_path))
    assert PLC in by_id(result)
    summary = result["summary"]
    assert summary["total"] == len(result["findings"])
    assert summary["to_review"] == summary["total"] - 1
    assert sum(summary["by_priority"].values()) == summary["total"]
    assert summary["by_status"]["patched"] == 1


def test_remediation_matches_through_alias(tmp_path):
    root = make_repo(tmp_path)
    status = root / "remediation" / "status.yml"
    status.write_text("items:\n  - { vuln_id: ICSA-24-100-01, asset_id: plc-ot01, status: accepted }\n", encoding="utf-8")
    ids = by_id(run(root))
    assert ids[PLC]["status"] == "accepted"
    assert ids["CVE-2024-0011::plc-ot01::firmware"]["status"] == "accepted"


def test_unknown_remediation_status_is_open_with_warning(tmp_path):
    root = make_repo(tmp_path)
    (root / "remediation" / "status.yml").write_text(
        "items:\n  - { vuln_id: CVE-2024-0001, asset_id: srv-it01, status: bizarre }\n", encoding="utf-8")
    result = run(root)
    assert by_id(result)[SRV]["status"] == "open"
    assert any("bizarre" in w for w in result["inputs"]["warnings"])


# ---------------------------------------------------------------- first_seen persistant

def test_first_seen_is_created_and_persists(tmp_path):
    root = make_repo(tmp_path)
    first = run(root)
    assert {f["first_seen"] for f in first["findings"]} == {"2026-12-17"}
    history = json.loads((root / "data" / "history.json").read_text(encoding="utf-8"))
    assert history["first_seen"][SRV] == "2026-12-17"

    # trois jours plus tard, une nouvelle CVE apparaît : l'ancienne garde sa date
    write_feed(root, "kev-enisa", [{
        "id": "CVE-2024-8888", "cvss": {"score": 5.0},
        "affected": [{"vendor": "microsoft", "product": "windows_server", "ranges": [{"end_excl": "2030"}]}],
    }])
    second = by_id(run(root, now=NOW + timedelta(days=3)))
    assert second[SRV]["first_seen"] == "2026-12-17"
    assert second["CVE-2024-8888::srv-it01::os"]["first_seen"] == "2026-12-20"


def test_first_seen_survives_a_disappearing_then_returning_finding(tmp_path):
    root = make_repo(tmp_path)
    run(root)
    feed = root / "data" / "feeds" / "nvd.json"
    saved = feed.read_text(encoding="utf-8")
    feed.unlink()
    assert SRV not in by_id(run(root, now=NOW + timedelta(days=1)))
    feed.write_text(saved, encoding="utf-8")
    assert by_id(run(root, now=NOW + timedelta(days=2)))[SRV]["first_seen"] == "2026-12-17"


def test_corrupt_history_restarts_with_warning(tmp_path):
    root = make_repo(tmp_path)
    run(root)
    (root / "data" / "history.json").write_text("n'importe quoi", encoding="utf-8")
    result = run(root, now=NOW + timedelta(days=1))
    assert any("history.json" in w for w in result["inputs"]["warnings"])
    assert by_id(result)[SRV]["first_seen"] == "2026-12-18"


# ---------------------------------------------------------------- sortie

def test_output_structure_matches_contract(tmp_path):
    result = run(make_repo(tmp_path))
    assert set(result) == {"generated_at", "inputs", "summary", "findings", "blind_spots"}
    assert result["generated_at"] == "2026-12-17T10:00:00Z"
    assert result["inputs"]["inventory_assets"] == 7
    assert result["inputs"]["actors"] == 5
    assert set(result["summary"]["by_priority"]) == {"critique", "elevee", "moyenne", "faible"}
    expected_keys = {
        "id", "vuln_id", "aliases", "title", "asset_id", "component_id", "relevance", "relevance_reason", "cvss",
        "epss", "kev", "references", "fixed_in", "mitigations", "score", "priority", "score_detail", "actors",
        "context", "action", "action_text", "target_days", "status", "status_detail", "first_seen",
    }
    for f in result["findings"]:
        assert set(f) == expected_keys
        assert f["id"] == f"{f['vuln_id']}::{f['asset_id']}::{f['component_id']}"
        assert 0 <= f["score"] <= 100 and isinstance(f["score"], int)
        assert f["relevance"] in ("A", "B", "C")
        assert f["action"] in ("patch", "compensate", "maintenance_window", "investigate")
        assert f["context"] in ("it", "ot")


def test_output_is_deterministic_and_atomic(tmp_path):
    root = make_repo(tmp_path)
    out = analyze(root, now=NOW)
    first = out.read_bytes()
    assert analyze(root, now=NOW).read_bytes() == first
    later = json.loads(analyze(root, now=NOW + timedelta(hours=5)).read_text(encoding="utf-8"))
    original = json.loads(first.decode("utf-8"))
    later.pop("generated_at"), original.pop("generated_at")
    # l'âge des sources vient du statut du fetch : le reste ne bouge pas d'une exécution à l'autre
    assert later == original
    assert not list((root / "data").glob("*.tmp"))
    text = first.decode("utf-8")
    assert text.endswith("\n") and "\n  " in text          # JSON indenté
    assert "é" in text and "\\u00e9" not in text            # UTF-8, pas d'échappement


def test_engine_writes_only_in_data(tmp_path):
    root = make_repo(tmp_path)
    before = {p.relative_to(root) for p in root.rglob("*") if p.is_file() and "data" not in p.parts}
    run(root)
    after = {p.relative_to(root) for p in root.rglob("*") if p.is_file() and "data" not in p.parts}
    assert before == after


def test_sources_not_modified(tmp_path):
    root = make_repo(tmp_path)
    feed = root / "data" / "feeds" / "nvd.json"
    before = feed.read_bytes()
    run(root)
    assert feed.read_bytes() == before


# ---------------------------------------------------------------- données réelles du dépôt, sans sources

def test_real_repository_data_without_feeds_gives_coherent_blind_spots(tmp_path):
    root = tmp_path / "real"
    for name in ("config", "inventory", "cti", "remediation"):
        shutil.copytree(REPO_ROOT / name, root / name)
    result = run(root)

    # lecture indépendante de l'inventaire
    assets = []
    for path in sorted((REPO_ROOT / "inventory" / "assets").glob("*.yml")):
        assets += yaml.safe_load(path.read_text(encoding="utf-8"))["assets"]
    assert len(assets) >= 33
    assert result["inputs"]["inventory_assets"] == len(assets)

    expected = set()
    for asset in assets:
        comps = asset.get("components") or []
        if not comps:
            expected.add((asset["id"], None))
        for comp in comps:
            if not comp.get("vendor") or not comp.get("product"):
                expected.add((asset["id"], comp["id"]))
    unidentified = {(s["asset_id"], s["component_id"]) for s in result["blind_spots"] if s["kind"] in ("unidentified", "no_components")}
    assert unidentified == expected and expected

    # sans sources : aucune détection, mais angles morts et état des sources présents
    assert result["findings"] == []
    assert result["summary"]["blind_spots"] == len(result["blind_spots"])
    assert result["inputs"]["feeds"]
    assert all(s["ok"] is False for s in result["inputs"]["feeds"].values())
    assert result["inputs"]["actors"] >= 1

    # les composants dont la marque est connue (version inconnue) ne sont pas des angles morts
    spot_keys = {(s["asset_id"], s["component_id"]) for s in result["blind_spots"]}
    for asset in assets:
        for comp in asset.get("components") or []:
            if comp.get("vendor") and comp.get("product"):
                assert (asset["id"], comp["id"]) not in spot_keys
    # les relevés jamais faits (observed: null) ne sont pas signalés « anciens »
    assert not [s for s in result["blind_spots"] if s["kind"] == "stale"]
    # le risk.yml réel est complet : pas de repli silencieux
    assert not [w for w in result["inputs"]["warnings"] if "risk" in w.lower()]
    assert (root / "data" / "findings.json").is_file() and (root / "data" / "history.json").is_file()


def test_real_blind_spot_reason_for_unknown_plc_firmware(tmp_path):
    root = tmp_path / "real"
    for name in ("config", "inventory", "cti", "remediation"):
        shutil.copytree(REPO_ROOT / name, root / name)
    spots = {(s["asset_id"], s["component_id"]): s for s in run(root)["blind_spots"]}
    if ("plc-n4-emu01", "firmware") in spots:    # tant que le firmware n'a pas été relevé
        assert spots[("plc-n4-emu01", "firmware")]["reason"] == "marque et version inconnues"


def test_exploited_target_days_shorten_the_deadline_only_for_exploited_vulns(tmp_path):
    base = by_id(run(make_repo(tmp_path / "a"))).values()
    root = make_repo(tmp_path / "b")
    risk = root / "config" / "risk.yml"
    data = yaml.safe_load(risk.read_text(encoding="utf-8"))
    for level in data["remediation_policy"]["it"].values():
        level["exploited_target_days"] = 1
    risk.write_text(yaml.safe_dump(data), encoding="utf-8")
    changed = by_id(run(root))
    exploited = plain = 0
    for f in base:
        if f["context"] != "it" or f["target_days"] is None:
            continue
        kev = f["kev"]
        if kev["cisa"] or kev["enisa"] or kev["ransomware"]:
            exploited += 1
            assert changed[f["id"]]["target_days"] == 1, f["id"]
        else:
            plain += 1
            assert changed[f["id"]]["target_days"] == f["target_days"], f["id"]
    assert exploited >= 1 and plain >= 1         # le jeu de test couvre les deux cas


def test_exploited_target_days_is_optional(tmp_path):
    root = make_repo(tmp_path)
    risk = root / "config" / "risk.yml"
    data = yaml.safe_load(risk.read_text(encoding="utf-8"))
    for level in data["remediation_policy"]["it"].values():
        level.pop("exploited_target_days", None)
    risk.write_text(yaml.safe_dump(data), encoding="utf-8")
    ids = by_id(run(root))
    assert ids[FW]["target_days"] == 7             # le délai ordinaire s'applique, sans avertissement
