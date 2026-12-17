"""Comparaison de versions : formats industriels et IT, plages, listes, doute."""
from __future__ import annotations

import pytest

from secveille.engine import versions as v


def cmp(a, b):
    return v.compare_text(a, b)


@pytest.mark.parametrize("a,b,expected", [
    ("2.9", "2.9.4", -1),
    ("V2.9", "v2.9.0", 0),
    ("V2.9.4", "V2.9", 1),
    ("17.6.3", "17.6.10", -1),
    ("7.0.5", "7.0.5", 0),
    ("2016", "2019", -1),
    ("2022", "2019", 1),
    ("v20", "20", 0),
    ("v20", "V19", 1),
    ("Windows 7", "7", 0),
    ("Windows Server 2016", "2016", 0),
    ("Windows 7", "Windows 10", -1),
    ("21H2", "21H1", 1),
    ("21H2", "22H1", -1),
    ("21H2", "21H2", 0),
    ("9.1R14", "9.1R2", 1),
    ("9.1R14", "9.1R14", 0),
    ("9.1R14", "9.1", 1),
    ("9.1R2", "9.2", -1),
    ("2008 R2", "2008", 1),
    ("2008 R2", "2012", -1),
    ("1.0.2k", "1.0.2j", 1),
    ("1.0.2k", "1.0.2", 1),
    ("1.0.0", "1", 0),
    ("2.9", "2.9.0.0", 0),
    ("1.2.3-beta1", "1.2.3", -1),
    ("1.2.3-rc2", "1.2.3-rc1", 1),
    ("1.2.3-rc1", "1.2.3-beta5", 1),
    ("1.0rc1", "1.0.1", -1),
    ("4.5(2)", "4.5(10)", -1),
    ("15.2(4)M3", "15.2(4)M4", -1),
    ("2024.03.1", "2024.3.1", 0),
    ("2.9 SP1", "2.9", 1),
])
def test_compare_known_formats(a, b, expected):
    assert cmp(a, b) == expected
    assert cmp(b, a) == -expected


@pytest.mark.parametrize("a,b", [
    ("9.1R14", "9.1.5"),        # lettre contre nombre
    ("1.0b2", "1.0"),           # a ou b suivis d'un nombre : bêta ou correctif ?
    ("2.9 SP1", "2.9 U1"),      # deux marqueurs de correctif différents
])
def test_compare_doubt_returns_none(a, b):
    assert cmp(a, b) is None


@pytest.mark.parametrize("value", [None, "", "  ", "*", "-", "unknown", "inconnue", "n/a", "latest", "all", "abc", "v", True])
def test_parse_unusable(value):
    assert v.parse(value) is None


def test_parse_strips_prefixes_and_trailing_zeros():
    assert v.parse("V2.9.0").tokens == (2, 9)
    assert v.parse("Windows Server 2016").tokens == (2016,)
    assert v.parse("9.1R14").tokens == (9, 1, "r", 14)
    assert v.parse("21H2").tokens == (21, "h", 2)
    assert v.parse("0").tokens == (0,)
    assert v.parse(2022).tokens == (2022,)


def test_range_check_bounds():
    inside = v.parse("2.9")
    rng = {"start_incl": "V2.0", "end_excl": "V2.9.4"}
    assert v.check_range(inside, rng) is True
    assert v.check_range(v.parse("V2.0"), rng) is True                      # borne basse incluse
    assert v.check_range(v.parse("V2.9.4"), rng) is False                   # borne haute exclue
    assert v.check_range(v.parse("V1.9"), rng) is False
    assert v.check_range(v.parse("V2.9.4"), {"end_incl": "V2.9.4"}) is True  # borne haute incluse
    assert v.check_range(v.parse("V2.0"), {"start_excl": "V2.0"}) is False   # borne basse exclue
    assert v.check_range(v.parse("V2.0.1"), {"start_excl": "V2.0"}) is True


def test_range_check_doubt_and_definite_exclusion():
    assert v.check_range(v.parse("9.1R14"), {"end_excl": "9.1.5"}) is None
    # une borne prouve la sortie même si l'autre est douteuse
    assert v.check_range(v.parse("3.0"), {"start_incl": "toto", "end_excl": "2.0"}) is False


def test_format_range():
    assert v.format_range({"start_incl": "2019", "end_excl": "2023"}) == "[2019, 2023["
    assert v.format_range({"start_excl": "1.0", "end_incl": "2.0"}) == "]1.0, 2.0]"
    assert v.format_range({"end_excl": "V2.9.4"}) == "]-infini, V2.9.4["
    assert v.format_range({"start_incl": "2.0"}) == "[2.0, +infini["


def test_evaluate_range_a():
    state, reason = v.evaluate("2022", [], [{"start_incl": "2019", "end_excl": "2023"}])
    assert state == v.AFFECTED
    assert reason == "Version 2022 dans la plage [2019, 2023["


def test_evaluate_out_of_range_means_no_detection():
    state, _ = v.evaluate("2023", [], [{"start_incl": "2019", "end_excl": "2023"}])
    assert state == v.OUTSIDE


def test_evaluate_exact_list():
    assert v.evaluate("V2.9", ["V2.8", "V2.9"], [])[0] == v.AFFECTED
    assert v.evaluate("V3.0", ["V2.8", "V2.9"], [])[0] == v.OUTSIDE
    assert v.evaluate("9.1R14", ["9.1R14"], None)[0] == v.AFFECTED


def test_evaluate_unknown_version_is_doubt():
    state, reason = v.evaluate(None, [], [{"end_excl": "2.0"}])
    assert state == v.DOUBT and "inconnue" in reason


def test_evaluate_unparseable_version_is_doubt():
    assert v.evaluate("n'importe quoi", ["1.0"], [])[0] == v.DOUBT
    assert v.evaluate("abc", ["1.0"], [])[0] == v.DOUBT


def test_evaluate_open_range_is_doubt_never_a():
    state, reason = v.evaluate("17.6.3", [], [{"start_incl": "17.6.0"}])
    assert state == v.DOUBT and "ouverte" in reason
    assert v.evaluate("17.5.0", [], [{"start_incl": "17.6.0"}])[0] == v.OUTSIDE
    assert v.evaluate("5", [], [{}])[0] == v.DOUBT   # plage sans aucune borne


def test_evaluate_uncomparable_is_doubt():
    assert v.evaluate("9.1R14", [], [{"end_excl": "9.1.5"}])[0] == v.DOUBT
    assert v.evaluate("1.0", [], [{"end_excl": "bientot"}])[0] == v.DOUBT


def test_evaluate_a_wins_over_doubt():
    state, _ = v.evaluate("2.0", ["tous"], [{"end_excl": "3.0"}])
    assert state == v.AFFECTED


def test_evaluate_nodata():
    assert v.evaluate("1.0", [], [])[0] == v.NODATA
    assert v.evaluate("1.0", ["*"], None)[0] == v.NODATA
