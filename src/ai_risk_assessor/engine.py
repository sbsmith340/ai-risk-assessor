"""Assessment engine: which GAI risks apply, how they score, and where the gaps are.

The applicability rules and starting scores below are this tool's method, not NIST's.
NIST AI 600-1 names the risks and suggests actions; it does not score them. Every rule
records the profile facts it used so a reviewer can see why a risk was rated as it was.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass, field

from .catalog import FUNCTIONS, Catalog
from .profile import Profile

#: How much full evidence coverage reduces likelihood: residual = L * (1 - FACTOR * coverage).
#: A method assumption, stated in every report.
RESIDUAL_FACTOR = 0.5

#: Score bands (5x5 likelihood x impact) with the approver and maximum acceptance period,
#: taken from the author's CISO program risk appetite statement (REF-01-002). Proposals
#: for a fictional enterprise; an adopting organization sets its own.
BANDS = (
    ("A", 1, 4, "System Owner after ISSO review", "12 months"),
    ("B", 5, 9, "CISO", "12 months"),
    ("C", 10, 16, "CEO on Security Governance Committee recommendation", "6 months"),
    ("D", 20, 25, "Board or Executive Committee (not delegable)", "3 months"),
)

#: Proposed NIST SP 800-53 Rev. 5 controls (Moderate baseline) for each GAI risk. This is
#: the author's mapping for planning purposes, not an official NIST crosswalk.
PROPOSED_CONTROLS: dict[str, tuple[str, ...]] = {
    "cbrn": ("PL-4", "RA-3", "SI-4", "AU-6"),
    "confabulation": ("RA-3", "SA-11", "SA-5", "PL-4", "AT-2"),
    "dangerous_content": ("PL-4", "SI-4", "AU-6", "IR-4"),
    "data_privacy": ("AC-3", "AC-4", "AC-6", "SC-8", "SC-28", "SI-12", "AU-2", "RA-3"),
    "environmental": (),
    "harmful_bias": ("RA-3", "CA-2", "SA-11"),
    "human_ai_config": ("AT-2", "AT-3", "PL-4", "SA-5"),
    "information_integrity": ("SI-7", "SI-4", "SA-5"),
    "information_security": (
        "AC-3",
        "AC-6",
        "CM-7",
        "SC-7",
        "SI-10",
        "SI-4",
        "RA-5",
        "AU-12",
        "SA-11",
    ),  # fmt: skip
    "intellectual_property": ("CM-10", "SA-4", "PL-4"),
    "obscene_content": ("PL-4", "SI-4", "IR-4", "AU-6"),
    "value_chain": ("SR-3", "SR-5", "SR-6", "SA-4", "SA-9", "CM-8", "RA-3"),
}


def band(score: int) -> tuple[str, str, str]:
    for name, low, high, approver, period in BANDS:
        if low <= score <= high:
            return name, approver, period
    raise ValueError(f"score {score} outside 1-25")


@dataclass
class Rating:
    applies: bool
    likelihood: int = 0
    impact: int = 0
    reasons: list[str] = field(default_factory=list)


def _clamp(v: int) -> int:
    return max(1, min(5, v))


def _rate(
    applies: bool, why: str, like: int, imp: int, mods: list[tuple[bool, str, int, int]]
) -> Rating:
    if not applies:
        return Rating(False, reasons=[why])
    r = Rating(True, like, imp, [why])
    for cond, text, dl, di in mods:
        if cond:
            r.likelihood += dl
            r.impact += di
            r.reasons.append(text)
    r.likelihood, r.impact = _clamp(r.likelihood), _clamp(r.impact)
    return r


def _text_like(p: Profile) -> bool:
    return bool({"text", "code"} & set(p.outputs))


RULES: dict[str, Callable[[Profile], Rating]] = {
    "confabulation": lambda p: _rate(
        _text_like(p), "generates text or code", 4, 2,
        [(p.autonomy == "autonomous", "acts without human review", 0, 2),
         (p.autonomy == "human_approval", "output drives approved actions", 0, 1),
         (p.decisions_about_people, "informs decisions about people", 0, 1),
         (p.external, "external users receive output", 0, 1)],
    ),
    "data_privacy": lambda p: _rate(
        bool({"pii", "phi", "pci"} & set(p.data_classes)), "processes PII, PHI or PCI data", 3, 4,
        [(bool(p.retrieval), "retrieves from internal sources", 1, 0),
         (p.external, "external users can query it", 1, 0),
         (bool({"phi", "pci"} & set(p.data_classes)), "regulated health or card data", 0, 1)],
    ),
    "information_security": lambda p: _rate(
        True, "every GAI system adds attack surface (prompt injection, data and model theft)", 3, 3,
        [(bool(p.tools), "it calls tools, so retrieved content can inject instructions", 1, 0),
         (p.tools_can_change_data, "its tools can change data or take actions", 0, 1),
         (p.internet_access, "model reaches the internet", 1, 0),
         (p.external, "exposed to external users", 1, 0),
         (p.sensitive, "holds confidential or personal data", 0, 1)],
    ),
    "human_ai_config": lambda p: _rate(
        True, "people act on model output", 3, 2,
        [(p.autonomy == "autonomous", "no human checkpoint", 1, 1),
         (p.decisions_about_people, "informs decisions about people", 0, 1)],
    ),
    "value_chain": lambda p: _rate(
        p.model_source != "self_trained" or bool(p.retrieval),
        "relies on third-party models or data", 3, 3,
        [(p.model_source == "open_weights", "open-weights model provenance to verify", 1, 0),
         (p.fine_tuned, "fine-tuning data adds supply chain", 1, 0),
         (p.sensitive, "sensitive data flows to the component", 0, 1)],
    ),
    "intellectual_property": lambda p: _rate(
        True, "generated content can reproduce protected material", 3, 2,
        [(p.external, "content is published to external users", 0, 1),
         (bool({"images", "audio", "video"} & set(p.outputs)), "generates media", 1, 0)],
    ),
    "information_integrity": lambda p: _rate(
        _text_like(p) and (p.external or p.decisions_about_people or bool(p.retrieval)),
        "its text informs others or decisions", 3, 2,
        [(p.external, "reaches external audiences", 0, 1),
         (p.internet_access, "can draw on unvetted web content", 1, 0)],
    ),
    "dangerous_content": lambda p: _rate(
        p.general_purpose or p.external, "open-ended generation", 2, 2,
        [(p.external, "external users can prompt it", 1, 2)],
    ),
    "obscene_content": lambda p: _rate(
        bool({"images", "video"} & set(p.outputs)) or (p.external and p.general_purpose),
        "generates imagery or open-ended content for external users", 2, 4,
        [(p.external, "external users can prompt it", 1, 0)],
    ),
    "cbrn": lambda p: _rate(
        p.general_purpose, "general-purpose model that can be asked about anything", 1, 5,
        [(p.external, "external users can prompt it", 1, 0)],
    ),
    "harmful_bias": lambda p: _rate(
        p.decisions_about_people or p.external, "affects people directly", 3, 4,
        [(p.decisions_about_people and p.autonomy == "autonomous",
          "automated decisions about people", 1, 1)],
    ),
    "environmental": lambda p: _rate(
        p.model_source == "self_trained" or p.fine_tuned, "trains or fine-tunes models", 2, 2, [],
    ),
}  # fmt: skip


@dataclass
class RiskEntry:
    risk_key: str
    name: str
    likelihood: int
    impact: int
    inherent: int
    coverage: float
    residual_likelihood: int
    residual: int
    band: str
    approver: str
    max_acceptance: str
    reasons: list[str]
    subcategories: list[str]
    gaps: list[str]
    actions: list[str]
    controls: tuple[str, ...]


@dataclass
class Assessment:
    profile: Profile
    entries: list[RiskEntry]
    not_applicable: dict[str, str]
    coverage_by_function: dict[str, dict[str, int]]
    gap_priority: list[tuple[str, int]]


def assess(profile: Profile, catalog: Catalog) -> Assessment:
    entries: list[RiskEntry] = []
    not_applicable: dict[str, str] = {}
    gap_weight: dict[str, int] = {}
    for key, risk in catalog.risks.items():
        rating = RULES[key](profile)
        if not rating.applies:
            not_applicable[key] = f"condition not met: {rating.reasons[0]}"
            continue
        subs = catalog.subcategories_for_risk(key)
        coverage = sum(profile.credit(s) for s in subs) / len(subs) if subs else 0.0
        residual_l = max(1, math.ceil(rating.likelihood * (1 - RESIDUAL_FACTOR * coverage)))
        inherent = rating.likelihood * rating.impact
        residual = residual_l * rating.impact
        b, approver, period = band(residual)
        gaps = [s for s in subs if profile.credit(s) < 1.0]
        for s in gaps:
            gap_weight[s] = gap_weight.get(s, 0) + residual
        gap_set = set(gaps)
        actions = [a.id for a in catalog.actions_for_risk(key) if a.subcategory in gap_set]
        entries.append(
            RiskEntry(
                key,
                risk.name,
                rating.likelihood,
                rating.impact,
                inherent,
                round(coverage, 2),
                residual_l,
                residual,
                b,
                approver,
                period,
                rating.reasons,
                subs,
                gaps,
                actions,
                PROPOSED_CONTROLS[key],
            )  # fmt: skip
        )
    entries.sort(key=lambda e: (-e.residual, -e.inherent, e.name))
    coverage_by_function: dict[str, dict[str, int]] = {}
    for f in FUNCTIONS:
        counts = {"implemented": 0, "partial": 0, "planned": 0, "none": 0}
        for s in catalog.subcategories.values():
            if s.function == f:
                ev = profile.evidence.get(s.id)
                counts[ev.status if ev else "none"] += 1
        coverage_by_function[f] = counts
    order = list(catalog.subcategories)
    gap_priority = sorted(gap_weight.items(), key=lambda kv: (-kv[1], order.index(kv[0])))
    return Assessment(profile, entries, not_applicable, coverage_by_function, gap_priority)
