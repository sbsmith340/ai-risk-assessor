"""Outputs: risk register (CSV and JSON), gap list (CSV) and a Markdown report."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from datetime import date

from .catalog import FUNCTIONS, Catalog
from .engine import BANDS, RESIDUAL_FACTOR, Assessment

REGISTER_FIELDS = [
    "risk_id", "gai_risk", "inherent_likelihood", "impact", "inherent_score", "evidence_coverage",
    "residual_likelihood", "residual_score", "band", "acceptance_approver", "max_acceptance",
    "rationale", "open_subcategories", "suggested_actions", "proposed_800_53_controls",
]  # fmt: skip


def _safe_cell(value: str) -> str:
    """Neutralise spreadsheet formula injection in text cells."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def register_rows(a: Assessment) -> list[dict[str, object]]:
    rows = []
    for n, e in enumerate(a.entries, 1):
        rows.append(
            {
                "risk_id": f"AIR-{n:02d}",
                "gai_risk": e.name,
                "inherent_likelihood": e.likelihood,
                "impact": e.impact,
                "inherent_score": e.inherent,
                "evidence_coverage": f"{e.coverage:.0%}",
                "residual_likelihood": e.residual_likelihood,
                "residual_score": e.residual,
                "band": e.band,
                "acceptance_approver": e.approver,
                "max_acceptance": e.max_acceptance,
                "rationale": "; ".join(e.reasons),
                "open_subcategories": "; ".join(e.gaps),
                "suggested_actions": "; ".join(e.actions),
                "proposed_800_53_controls": "; ".join(e.controls) or "none in SP 800-53",
            }
        )
    return rows


def register_csv(a: Assessment) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=REGISTER_FIELDS, lineterminator="\n")
    w.writeheader()
    for row in register_rows(a):
        w.writerow({k: _safe_cell(v) if isinstance(v, str) else v for k, v in row.items()})
    return buf.getvalue()


def register_json(a: Assessment, catalog: Catalog) -> str:
    doc = {
        "system": a.profile.name,
        "method": {"residual_factor": RESIDUAL_FACTOR, "bands": [list(b) for b in BANDS]},
        "sources": list(catalog.sources),
        "risks": register_rows(a),
        "not_applicable": a.not_applicable,
        "coverage_by_function": a.coverage_by_function,
        "profile": asdict(a.profile),
    }
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def gaps_csv(a: Assessment, catalog: Catalog) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["priority", "subcategory", "status", "weight", "nist_text"])
    for n, (sub, weight) in enumerate(a.gap_priority, 1):
        ev = a.profile.evidence.get(sub)
        w.writerow([n, sub, ev.status if ev else "none", weight, catalog.subcategories[sub].text])
    return buf.getvalue()


def _sentence(text: str) -> str:
    return (text[:1].upper() + text[1:] + ".") if text else ""


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(a: Assessment, catalog: Catalog, today: date | None = None) -> str:
    p, today = a.profile, today or date.today()
    out = [
        f"# AI risk assessment: {_md(p.name)}",
        "",
        f"Owner: {_md(p.owner)} | Assessed: {today.isoformat()} | "
        f"Frameworks: NIST AI RMF 1.0 (AI 100-1), Generative AI Profile (AI 600-1)",
        "",
        f"> {_md(p.description)}",
        "",
        "## Summary",
        "",
    ]
    by_band = {b[0]: sum(1 for e in a.entries if e.band == b[0]) for b in BANDS}
    out += [
        f"{len(a.entries)} of {len(catalog.risks)} generative AI risks apply. "
        f"Residual bands: " + ", ".join(f"{k} {v}" for k, v in by_band.items()) + ".",
        "",
    ]
    top = [e for e in a.entries if e.band in ("C", "D")]
    if top:
        out.append(
            "Needs executive attention: "
            + "; ".join(f"{e.name} (residual {e.residual}, band {e.band})" for e in top)
            + "."
        )
    else:
        out.append("No residual risk reaches band C or D.")
    out += [
        "",
        "## Risk register",
        "",
        "| ID | GAI risk | L x I (inherent) | Evidence coverage | Residual | Band | Accept by |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in register_rows(a):
        out.append(
            f"| {row['risk_id']} | {row['gai_risk']} | {row['inherent_likelihood']} x "
            f"{row['impact']} = {row['inherent_score']} | {row['evidence_coverage']} | "
            f"{row['residual_score']} | {row['band']} | {row['acceptance_approver']} |"
        )
    out += ["", "## Why each risk was rated as it was", ""]
    for row, e in zip(register_rows(a), a.entries, strict=True):
        controls = ", ".join(e.controls) or "none in SP 800-53"
        out += [
            f"**{row['risk_id']} {e.name}.** {_sentence('; '.join(e.reasons))} "
            f"Open AI RMF outcomes: {len(e.gaps)} of {len(e.subcategories)}. "
            f"Proposed controls: {controls}.",
            "",
        ]
    if a.not_applicable:
        out += ["Not applicable to this profile:", ""]
        out += [f"- {catalog.risks[k].name}: {v}" for k, v in a.not_applicable.items()]
        out.append("")
    out += [
        "## AI RMF coverage by function",
        "",
        "| Function | Implemented | Partial | Planned | No evidence |",
        "|---|---|---|---|---|",
    ]
    for f in FUNCTIONS:
        c = a.coverage_by_function[f]
        out.append(f"| {f} | {c['implemented']} | {c['partial']} | {c['planned']} | {c['none']} |")
    out += [
        "",
        "## Top gaps to close",
        "",
        "Weight is the sum of the residual scores of the applicable risks that the outcome "
        "supports, so it favours outcomes that reduce several large risks at once.",
        "",
    ]
    for sub, weight in a.gap_priority[:8]:
        ev = a.profile.evidence.get(sub)
        out.append(
            f"- **{sub}** ({ev.status if ev else 'no evidence'}, weight {weight}): "
            f"{_md(catalog.subcategories[sub].text)}"
        )
    out += [
        "",
        "## Method and limits",
        "",
        "- Framework text, risk definitions and suggested-action links are NIST's, extracted "
        "from AI 100-1 and AI 600-1 (file hashes in `data/`).",
        "- Applicability rules and starting scores are this tool's method; NIST does not "
        "score risks. Each rating lists the profile facts it used.",
        f"- Residual likelihood = inherent likelihood x (1 - {RESIDUAL_FACTOR} x evidence "
        "coverage), where coverage is the share of linked AI RMF outcomes with evidence "
        "(implemented 1, partial 0.5), rounded up so thin evidence does not lower a rating. "
        "Self-reported evidence is not verified by the tool.",
        "- SP 800-53 control mappings are proposals for planning, not an official NIST crosswalk.",
        "- Bands and acceptance authorities are configurable defaults, not a standard.",
        "",
    ]
    return "\n".join(out)
