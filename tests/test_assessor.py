"""Offline tests for the AI risk assessor (catalog integrity, rules, scoring, outputs)."""

from __future__ import annotations

import copy
import csv
import io
import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai_risk_assessor import catalog as catalog_mod  # noqa: E402
from ai_risk_assessor.cli import main  # noqa: E402
from ai_risk_assessor.engine import BANDS, RULES, assess, band  # noqa: E402
from ai_risk_assessor.profile import ProfileError, parse  # noqa: E402
from ai_risk_assessor.report import gaps_csv, markdown, register_csv, register_json  # noqa: E402

EXAMPLE = ROOT / "examples" / "reference-copilot.yaml"


@pytest.fixture(scope="module")
def cat():
    return catalog_mod.load()


@pytest.fixture
def doc():
    return yaml.safe_load(EXAMPLE.read_text())


# --- catalog: matches what the NIST documents state --------------------------------


def test_catalog_counts_match_nist(cat):
    assert len(cat.categories) == 19
    assert len(cat.subcategories) == 72
    assert len(cat.risks) == 12
    assert len(cat.actions) == 211


def test_catalog_spot_checks_verbatim_text(cat):
    assert cat.subcategories["GOVERN 1.1"].text == (
        "Legal and regulatory requirements involving AI are understood, managed, and documented."
    )
    assert cat.subcategories["MANAGE 2.4"].text.startswith("Mechanisms are in place and applied")
    assert cat.categories["MAP 2"] == "Categorization of the AI system is performed."
    assert cat.risks["confabulation"].name == "Confabulation"


def test_catalog_records_source_hashes(cat):
    docs = {s["document"]: s for s in cat.sources}
    assert set(docs) == {"NIST AI 100-1", "NIST AI 600-1"}
    assert all(len(s["pdf_sha256"]) == 64 for s in docs.values())


def test_every_risk_has_linked_actions_and_subcategories(cat):
    for key in cat.risks:
        assert cat.actions_for_risk(key), key
        assert set(cat.subcategories_for_risk(key)) <= set(cat.subcategories)


def test_validate_rejects_a_broken_catalog(cat):
    broken = catalog_mod.Catalog(
        dict(list(cat.subcategories.items())[:-1]), cat.categories, cat.risks, cat.actions, ()
    )
    with pytest.raises(catalog_mod.CatalogError, match="subcategory counts"):
        catalog_mod.validate(broken)


# --- profile validation -------------------------------------------------------------


def test_example_profile_parses(cat, doc):
    p = parse(doc, cat)
    assert p.users == "internal" and p.sensitive and not p.external
    assert p.evidence["GOVERN 1.6"].status == "implemented"


@pytest.mark.parametrize(
    "path,value,match",
    [
        (("system", "users"), "everyone", "users must be one of"),
        (("system", "fine_tuned"), "no", "true or false"),
        (("system", "outputs"), [], "at least one output"),
        (("system", "data_classes"), ["ssn"], "data_classes"),
        (("system", "name"), " ", "name is required"),
    ],
)
def test_profile_rejects_bad_values(cat, doc, path, value, match):
    doc[path[0]][path[1]] = value
    with pytest.raises(ProfileError, match=match):
        parse(doc, cat)


def test_profile_rejects_unknown_subcategory_and_status(cat, doc):
    bad = copy.deepcopy(doc)
    bad["evidence"]["GOVERN 9.9"] = {"status": "implemented"}
    with pytest.raises(ProfileError, match="unknown AI RMF subcategory"):
        parse(bad, cat)
    bad = copy.deepcopy(doc)
    bad["evidence"]["GOVERN 1.1"] = {"status": "done"}
    with pytest.raises(ProfileError, match="status must be one of"):
        parse(bad, cat)


# --- rules and scoring --------------------------------------------------------------


def test_every_risk_has_a_rule(cat):
    assert set(RULES) == set(cat.risks)


@pytest.mark.parametrize(
    "score,expected",
    [(1, "A"), (4, "A"), (5, "B"), (9, "B"), (10, "C"), (16, "C"), (20, "D"), (25, "D")],
)
def test_bands(score, expected):
    assert band(score)[0] == expected


def test_all_possible_5x5_scores_fall_in_a_band():
    for like in range(1, 6):
        for imp in range(1, 6):
            assert band(like * imp)[0] in {b[0] for b in BANDS}


def test_example_applicability(cat, doc):
    a = assess(parse(doc, cat), cat)
    applies = {e.risk_key for e in a.entries}
    assert {"data_privacy", "information_security", "confabulation", "value_chain"} <= applies
    # Internal, advisory, no media, no training: these must not be invented.
    assert {"obscene_content", "environmental", "harmful_bias"} <= set(a.not_applicable)


def test_external_autonomous_system_scores_higher(cat, doc):
    base = assess(parse(doc, cat), cat)
    risky = copy.deepcopy(doc)
    risky["system"].update(users="external", autonomy="autonomous", internet_access=True)
    worse = assess(parse(risky, cat), cat)
    s = {e.risk_key: e.inherent for e in base.entries}
    w = {e.risk_key: e.inherent for e in worse.entries}
    assert w["information_security"] > s["information_security"]
    assert w["confabulation"] > s["confabulation"]
    assert "harmful_bias" in w and "harmful_bias" not in s


def test_write_capable_tools_raise_security_impact(cat, doc):
    base = {e.risk_key: e for e in assess(parse(doc, cat), cat).entries}
    agent = copy.deepcopy(doc)
    agent["system"]["tools_can_change_data"] = True
    worse = {e.risk_key: e for e in assess(parse(agent, cat), cat).entries}
    assert worse["information_security"].impact == base["information_security"].impact + 1


def test_not_applicable_reason_is_stated(cat, doc):
    a = assess(parse(doc, cat), cat)
    assert a.not_applicable["environmental"] == "condition not met: trains or fine-tunes models"


def test_evidence_lowers_residual_but_never_below_one(cat, doc):
    none = copy.deepcopy(doc)
    none["evidence"] = {}
    full = copy.deepcopy(doc)
    full["evidence"] = {s: {"status": "implemented"} for s in cat.subcategories}
    r_none = {e.risk_key: e for e in assess(parse(none, cat), cat).entries}
    r_full = {e.risk_key: e for e in assess(parse(full, cat), cat).entries}
    for key, e in r_full.items():
        assert e.coverage == 1.0 and not e.gaps and not e.actions
        assert 1 <= e.residual_likelihood <= r_none[key].residual_likelihood
        assert r_none[key].residual == r_none[key].inherent  # no evidence, no reduction


def test_partial_counts_half(cat, doc):
    half = copy.deepcopy(doc)
    half["evidence"] = {s: {"status": "partial"} for s in cat.subcategories}
    for e in assess(parse(half, cat), cat).entries:
        assert e.coverage == 0.5
        assert e.gaps == e.subcategories  # partial is still an open gap


def test_suggested_actions_are_nist_actions_for_open_gaps(cat, doc):
    a = assess(parse(doc, cat), cat)
    by_id = {x.id: x for x in cat.actions}
    for e in a.entries:
        for aid in e.actions:
            assert e.risk_key in by_id[aid].gai_risks
            assert by_id[aid].subcategory in e.gaps


def test_register_is_sorted_by_residual(cat, doc):
    a = assess(parse(doc, cat), cat)
    scores = [e.residual for e in a.entries]
    assert scores == sorted(scores, reverse=True)


# --- outputs ------------------------------------------------------------------------


def test_csv_neutralises_formula_injection(cat, doc):
    evil = copy.deepcopy(doc)
    evil["system"]["name"] = "=HYPERLINK(1)"
    a = assess(parse(evil, cat), cat)
    rows = list(csv.DictReader(io.StringIO(register_csv(a))))
    assert rows and all(not str(v).startswith("=") for r in rows for v in r.values())


def test_json_and_gaps_outputs(cat, doc):
    a = assess(parse(doc, cat), cat)
    data = json.loads(register_json(a, cat))
    assert len(data["risks"]) == len(a.entries)
    assert data["method"]["residual_factor"] == 0.5
    gap_rows = list(csv.reader(io.StringIO(gaps_csv(a, cat))))
    assert gap_rows[0] == ["priority", "subcategory", "status", "weight", "nist_text"]
    assert all(r[1] in cat.subcategories for r in gap_rows[1:])


def test_markdown_states_its_limits(cat, doc):
    md = markdown(assess(parse(doc, cat), cat), cat)
    assert "not an official NIST crosswalk" in md
    assert "Self-reported evidence is not verified" in md
    assert md.count("| AIR-") == len(assess(parse(doc, cat), cat).entries)


def test_cli_end_to_end(tmp_path, capsys):
    assert main(["assess", str(EXAMPLE), "--out", str(tmp_path)]) == 0
    for name in ("report.md", "risk_register.csv", "risk_register.json", "gaps.csv"):
        assert (tmp_path / name).stat().st_size > 0
    assert "risks apply" in capsys.readouterr().out


def test_cli_reports_profile_errors(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("system: {name: x}\n")
    assert main(["assess", str(bad), "--out", str(tmp_path)]) == 2
    assert "profile error" in capsys.readouterr().err


def test_cli_catalog(capsys):
    assert main(["catalog"]) == 0
    assert "72 subcategories" in capsys.readouterr().out
