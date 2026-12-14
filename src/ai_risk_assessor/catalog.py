"""NIST AI RMF 1.0 and Generative AI Profile catalogs, loaded from the sourced JSON in data/.

The JSON files were extracted from the NIST PDFs (hashes recorded in each file's
``source`` block) and are the only place framework text comes from. Nothing in this
package paraphrases or adds to NIST's wording.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path

DATA = Path(__file__).resolve().parents[2] / "data"
FUNCTIONS = ("GOVERN", "MAP", "MEASURE", "MANAGE")
_SUB_ID = re.compile(r"^(GOVERN|MAP|MEASURE|MANAGE) (\d+)\.(\d+)$")
_ACTION_ID = re.compile(r"^(GV|MP|MS|MG)-(\d+)\.(\d+)-(\d{3})$")
_PREFIX = {"GV": "GOVERN", "MP": "MAP", "MS": "MEASURE", "MG": "MANAGE"}


@dataclass(frozen=True)
class Subcategory:
    id: str
    text: str

    @property
    def function(self) -> str:
        return self.id.split()[0]


@dataclass(frozen=True)
class GaiRisk:
    key: str
    name: str
    definition: str


@dataclass(frozen=True)
class Action:
    id: str
    subcategory: str
    action: str
    gai_risks: tuple[str, ...]


@dataclass(frozen=True)
class Catalog:
    subcategories: dict[str, Subcategory]
    categories: dict[str, str]
    risks: dict[str, GaiRisk]
    actions: tuple[Action, ...]
    sources: tuple[dict, ...]

    def actions_for_risk(self, risk_key: str) -> list[Action]:
        return [a for a in self.actions if risk_key in a.gai_risks]

    def subcategories_for_risk(self, risk_key: str) -> list[str]:
        """Subcategories whose GAI Profile actions are tagged with this risk, in AI RMF order."""
        wanted = {a.subcategory for a in self.actions_for_risk(risk_key)}
        return [s for s in self.subcategories if s in wanted]


class CatalogError(ValueError):
    pass


@cache
def load(data_dir: Path = DATA) -> Catalog:
    rmf = json.loads((data_dir / "ai_rmf_1_0.json").read_text(encoding="utf-8"))
    gai = json.loads((data_dir / "nist_ai_600_1.json").read_text(encoding="utf-8"))
    subs = {s["id"]: Subcategory(s["id"], s["text"]) for s in rmf["subcategories"]}
    cats = {c["id"]: c["text"] for c in rmf["categories"]}
    risks = {r["key"]: GaiRisk(r["key"], r["name"], r["definition"]) for r in gai["risks"]}
    actions = tuple(
        Action(a["id"], a["subcategory"], a["action"], tuple(a["gai_risks"]))
        for a in gai["actions"]
    )
    catalog = Catalog(subs, cats, risks, actions, (rmf["source"], gai["source"]))
    validate(catalog)
    return catalog


def validate(c: Catalog) -> None:
    """Structural checks against what the NIST documents state."""
    problems: list[str] = []
    counts = {f: sum(1 for s in c.subcategories.values() if s.function == f) for f in FUNCTIONS}
    if counts != {"GOVERN": 19, "MAP": 18, "MEASURE": 22, "MANAGE": 13}:
        problems.append(f"subcategory counts {counts} do not match AI RMF 1.0 (19/18/22/13)")
    if len(c.categories) != 19:
        problems.append(f"{len(c.categories)} categories, AI RMF 1.0 has 19")
    if len(c.risks) != 12:
        problems.append(f"{len(c.risks)} GAI risks, AI 600-1 lists 12")
    for s in c.subcategories.values():
        if not _SUB_ID.match(s.id) or not s.text:
            problems.append(f"malformed subcategory {s.id!r}")
    seen: set[str] = set()
    for a in c.actions:
        m = _ACTION_ID.match(a.id)
        if not m:
            problems.append(f"malformed action id {a.id!r}")
            continue
        if a.id in seen:
            problems.append(f"duplicate action {a.id}")
        seen.add(a.id)
        expected = f"{_PREFIX[m.group(1)]} {m.group(2)}.{m.group(3)}"
        if a.subcategory != expected or a.subcategory not in c.subcategories:
            problems.append(f"{a.id} points at {a.subcategory!r}")
        for r in a.gai_risks:
            if r not in c.risks:
                problems.append(f"{a.id} tags unknown risk {r!r}")
    if problems:
        raise CatalogError("; ".join(problems))
