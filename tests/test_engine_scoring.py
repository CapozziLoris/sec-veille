"""Score (docs/CONTRAT.md, section 7) : termes, plafonds, seuils, paramètres lus dans risk.yml."""
from __future__ import annotations

import copy

import pytest
import yaml

from engine_support import FIXTURES, by_id, make_repo, run
from secveille.engine import scoring
from secveille.engine.risk import load_risk
from secveille.engine.util import Warnings


@pytest.fixture()
def cfg():
    warn = Warnings()
    config = load_risk(FIXTURES / "repo", warn)
    assert warn.as_list() == []      # le risk.yml de test est complet
    return config


def compute(cfg, **over):
    args = dict(
        relevance="A", kev_cisa=False, kev_enisa=False, ransomware=False, epss=None, cvss=None,
        criticality=0, safety_related=False, internet_exposed=False, reachable_domains=[], max_likelihood=0,
    )
    args.update(over)
    return scoring.compute(cfg, **args)


def test_zero_everything(cfg):
    score, priority, detail = compute(cfg)
    assert (score, priority) == (0, "faible")
    assert detail["relevance_multiplier"] == 1.0


@pytest.mark.parametrize("epss,points", [(0.97, 25), (0.50, 25), (0.49, 15), (0.10, 15), (0.05, 5), (0.01, 5), (0.009, 0), (None, 0)])
def test_epss_tiers(cfg, epss, points):
    assert compute(cfg, epss=epss)[2]["exploitation"] == points


def test_exploitation_takes_the_max_then_adds_ransomware(cfg):
    assert compute(cfg, kev_cisa=True, epss=0.9)[2]["exploitation"] == 40       # max(40, 25), pas la somme
    assert compute(cfg, kev_cisa=True, kev_enisa=True)[2]["exploitation"] == 40
    assert compute(cfg, kev_cisa=True, ransomware=True)[2]["exploitation"] == 50
    assert compute(cfg, epss=0.2, ransomware=True)[2]["exploitation"] == 25     # 15 + 10


def test_severity_scales_and_caps(cfg):
    assert compute(cfg, cvss=7.5)[2]["severity"] == 15
    assert compute(cfg, cvss=10)[2]["severity"] == 20
    assert compute(cfg, cvss=None)[2]["severity"] == 0
    capped = copy.deepcopy(cfg)
    capped["scoring"]["severity"]["cvss_max_points"] = 15
    assert compute(capped, cvss=9)[2]["severity"] == 15


def test_asset_criticality_and_safety_bonus(cfg):
    assert compute(cfg, criticality=5)[2]["asset"] == 20
    assert compute(cfg, criticality=5, safety_related=True)[2]["asset"] == 30
    assert compute(cfg, criticality=1)[2]["asset"] == 4


def test_exposure_is_max_not_sum_and_capped(cfg):
    assert compute(cfg, internet_exposed=True)[2]["exposure"] == 15
    assert compute(cfg, reachable_domains=["it", "industrial"])[2]["exposure"] == 8
    assert compute(cfg, reachable_domains=["security"])[2]["exposure"] == 3
    assert compute(cfg, reachable_domains=["zone-inconnue"])[2]["exposure"] == 0
    assert compute(cfg, internet_exposed=True, reachable_domains=["it"])[2]["exposure"] == 15
    low = copy.deepcopy(cfg)
    low["scoring"]["exposure"]["cap"] = 6
    assert compute(low, internet_exposed=True)[2]["exposure"] == 6


def test_actors_points_use_the_max_likelihood_and_cap(cfg):
    # échelle de vraisemblance de 1 à 4, 2.5 points par niveau, cap 10
    assert compute(cfg, max_likelihood=1)[2]["actors"] == 2.5
    assert compute(cfg, max_likelihood=3)[2]["actors"] == 7.5     # 3 x 2.5
    assert compute(cfg, max_likelihood=4)[2]["actors"] == 10      # 4 x 2.5 = 10, le plafond est atteint exactement
    assert compute(cfg, max_likelihood=0)[2]["actors"] == 0
    low = copy.deepcopy(cfg)
    low["scoring"]["actors"]["cap"] = 6
    assert compute(low, max_likelihood=4)[2]["actors"] == 6       # 10 plafonné à 6


def test_actors_term_cap_stays_reachable_with_level_4_in_real_config():
    """Dépôt réel : 2.5 points par niveau, donc le niveau maximal 4 atteint le plafond de 10 (avant : 5 x 2)."""
    from pathlib import Path
    real = load_risk(Path(__file__).resolve().parents[1], Warnings())
    conf = real["scoring"]["actors"]
    assert conf["points_per_likelihood_level"] == 2.5 and conf["cap"] == 10
    assert conf["points_per_likelihood_level"] * 4 == conf["cap"]
    points, notes = scoring.actors_points(real, 4)
    assert points == 10 and "plafonné" not in notes[0]            # pile au plafond : pas de mention de plafonnement
    assert scoring.actors_points(real, 3)[0] == 7.5


def test_actors_points_accepts_decimal_points_per_level(cfg):
    other = copy.deepcopy(cfg)
    other["scoring"]["actors"]["points_per_likelihood_level"] = 1.25
    assert compute(other, max_likelihood=3)[2]["actors"] == 3.75  # 3 x 1.25


def test_total_is_capped_at_100_and_uncapped_value_is_kept(cfg):
    score, priority, detail = compute(
        cfg, kev_cisa=True, ransomware=True, cvss=10, criticality=5, safety_related=True,
        internet_exposed=True, max_likelihood=4,
    )
    assert score == 100 and priority == "critique"
    assert detail["score_uncapped"] == 125       # 50 + 20 + 30 + 15 + 10 (acteurs : 4 x 2.5 = 10)


@pytest.mark.parametrize("relevance,expected", [("A", 40), ("B", 28), ("C", 16)])
def test_relevance_multiplier(cfg, relevance, expected):
    score, _, detail = compute(cfg, relevance=relevance, kev_cisa=True)
    assert score == expected
    assert detail["relevance_multiplier"] == cfg["scoring"]["relevance_multiplier"][relevance]


@pytest.mark.parametrize("score,expected", [
    (100, "critique"), (80, "critique"), (79, "elevee"), (60, "elevee"), (59, "moyenne"),
    (40, "moyenne"), (39, "faible"), (0, "faible"),
])
def test_priority_thresholds(cfg, score, expected):
    assert scoring.priority(cfg, score) == expected


def test_thresholds_come_from_risk_yml(cfg):
    other = copy.deepcopy(cfg)
    other["thresholds"] = {"critique": 50, "elevee": 30, "moyenne": 10}
    assert scoring.priority(other, 50) == "critique"
    assert scoring.priority(other, 9) == "faible"


def test_no_weight_is_hardcoded(cfg):
    other = copy.deepcopy(cfg)
    other["scoring"]["exploitation"]["kev_cisa"] = 12
    other["scoring"]["asset"]["criticality_points_per_level"] = 1
    other["scoring"]["relevance_multiplier"]["B"] = 0.5
    score, _, detail = compute(other, relevance="B", kev_cisa=True, criticality=4)
    assert detail["exploitation"] == 12 and detail["asset"] == 4
    assert score == 8                            # (12 + 4) * 0.5


def test_score_detail_lists_every_term(cfg):
    _, _, detail = compute(cfg, kev_cisa=True, cvss=9.8, criticality=3)
    for key in ("exploitation", "severity", "asset", "exposure", "actors", "relevance_multiplier", "subtotal", "score_uncapped", "notes"):
        assert key in detail
    assert any("KEV CISA" in n for n in detail["notes"])


# ---------------------------------------------------------------- sur les données de test

def test_score_of_findings_in_fixture(tmp_path):
    ids = by_id(run(make_repo(tmp_path)))
    plc = ids["CVE-2024-0004::plc-ot01::firmware"]
    assert plc["score_detail"]["exploitation"] == 15      # EPSS 0.2
    assert plc["score_detail"]["severity"] == 18.2        # CVSS 9.1 du NVD
    assert plc["score_detail"]["asset"] == 30             # criticité 5 + sécurité des personnes
    assert plc["score_detail"]["exposure"] == 8           # joignable depuis une zone industrielle
    assert plc["score_detail"]["actors"] == 7.5           # vraisemblance maximale 3 x 2.5 points par niveau
    # 15 + 18.2 + 30 + 8 + 7.5 = 78.7, arrondi à 79 (avant : 2 points par niveau, 6 points, 77.2 donc 77) ; reste élevée (< 80)
    assert (plc["score"], plc["priority"]) == (79, "elevee")

    fw = ids["CVE-2024-0003::fw-edge::firmware"]
    assert fw["score_detail"]["exploitation"] == 50       # KEV CISA 40 + ransomware 10
    assert fw["score_detail"]["exposure"] == 15
    assert fw["score_detail"]["actors"] == 10             # vraisemblance maximale 4 x 2.5 = 10, plafond atteint (avant : 4 x 2 = 8)
    assert fw["score_detail"]["score_uncapped"] == 114.6  # 50 + 19.6 + 20 + 15 + 10 (avant : 112.6 avec 8 points d'acteurs)
    assert (fw["score"], fw["priority"]) == (100, "critique")

    assert "CVE-2024-0002::srv-it01::web" not in ids     # version inconnue, pas exploitée : comptée dans les angles morts
    sw = ids["CVE-2024-0007::sw-ot03::firmware"]         # pertinence B (plage ouverte) : x 0.7
    assert sw["score_detail"]["relevance_multiplier"] == 0.7

    # srv-it01 : 5 (EPSS) + 16 (CVSS 8) + 12 (criticité 3) + 15 (Internet) + 7.5 (acteur a-remote, vraisemblance 3 x 2.5) = 55.5, arrondi à 56
    # (avant : 6 points d'acteurs, 54) ; reste moyenne (< 60)
    assert (ids["CVE-2024-0001::srv-it01::os"]["score"], ids["CVE-2024-0001::srv-it01::os"]["priority"]) == (56, "moyenne")


def test_findings_sorted_by_score_descending(tmp_path):
    scores = [f["score"] for f in run(make_repo(tmp_path))["findings"]]
    assert scores == sorted(scores, reverse=True) and len(scores) > 5


def test_missing_risk_keys_use_documented_defaults_and_are_reported(tmp_path):
    root = make_repo(tmp_path)
    risk = root / "config" / "risk.yml"
    data = yaml.safe_load(risk.read_text(encoding="utf-8"))
    del data["scoring"]["actors"]["cap"]
    del data["thresholds"]["moyenne"]
    data["scoring"]["severity"]["cvss_points_per_unit"] = "beaucoup"
    risk.write_text(yaml.safe_dump(data), encoding="utf-8")
    result = run(root)
    warnings = result["inputs"]["warnings"]
    assert any("scoring.actors.cap" in w for w in warnings)
    assert any("thresholds.moyenne" in w for w in warnings)
    assert any("cvss_points_per_unit" in w for w in warnings)
    assert by_id(result)["CVE-2024-0003::fw-edge::firmware"]["score"] == 100      # le moteur tourne avec les défauts


def test_changing_risk_yml_changes_the_score_without_touching_code(tmp_path):
    root = make_repo(tmp_path)
    risk = root / "config" / "risk.yml"
    data = yaml.safe_load(risk.read_text(encoding="utf-8"))
    data["scoring"]["asset"]["criticality_points_per_level"] = 1
    risk.write_text(yaml.safe_dump(data), encoding="utf-8")
    f = by_id(run(root))["CVE-2024-0001::srv-it01::os"]
    # 5 + 16 + 3 (criticité 3 x 1) + 15 + 7.5 (acteurs) = 46.5, arrondi à 47 (avant : 6 points d'acteurs, 45)
    assert f["score_detail"]["asset"] == 3 and f["score"] == 47

