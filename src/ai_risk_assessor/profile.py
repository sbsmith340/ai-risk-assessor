"""The AI system profile an assessment starts from (a YAML file the assessor fills in)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .catalog import Catalog

USERS = ("internal", "external", "both")
AUTONOMY = ("advisory", "human_approval", "autonomous")
MODEL_SOURCE = ("third_party_api", "open_weights", "self_trained")
OUTPUTS = ("text", "code", "images", "audio", "video")
DATA_CLASSES = ("public", "internal", "confidential", "pii", "phi", "pci")
STATUS = ("implemented", "partial", "planned", "none")
CREDIT = {"implemented": 1.0, "partial": 0.5, "planned": 0.0, "none": 0.0}


class ProfileError(ValueError):
    pass


@dataclass(frozen=True)
class Evidence:
    status: str
    ref: str = ""


@dataclass(frozen=True)
class Profile:
    name: str
    owner: str
    description: str
    users: str
    autonomy: str
    model_source: str
    outputs: tuple[str, ...]
    data_classes: tuple[str, ...]
    general_purpose: bool
    fine_tuned: bool
    decisions_about_people: bool
    internet_access: bool
    tools_can_change_data: bool = False
    tools: tuple[str, ...] = ()
    retrieval: tuple[str, ...] = ()
    evidence: dict[str, Evidence] = field(default_factory=dict)

    @property
    def external(self) -> bool:
        return self.users in ("external", "both")

    @property
    def sensitive(self) -> bool:
        return bool({"pii", "phi", "pci", "confidential"} & set(self.data_classes))

    def credit(self, subcategory: str) -> float:
        ev = self.evidence.get(subcategory)
        return CREDIT[ev.status] if ev else 0.0


def _choice(raw: dict, key: str, allowed: tuple[str, ...]) -> str:
    value = raw.get(key)
    if value not in allowed:
        raise ProfileError(f"system.{key} must be one of {', '.join(allowed)} (got {value!r})")
    return value


def _choices(raw: dict, key: str, allowed: tuple[str, ...]) -> tuple[str, ...]:
    values = raw.get(key) or []
    if not isinstance(values, list):
        raise ProfileError(f"system.{key} must be a list")
    bad = [v for v in values if v not in allowed]
    if bad:
        raise ProfileError(f"system.{key}: {bad} not in {', '.join(allowed)}")
    return tuple(dict.fromkeys(values))


def _flag(raw: dict, key: str) -> bool:
    value = raw.get(key)
    if not isinstance(value, bool):
        raise ProfileError(f"system.{key} must be true or false (got {value!r})")
    return value


def _strings(raw: dict, key: str) -> tuple[str, ...]:
    values = raw.get(key) or []
    if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
        raise ProfileError(f"system.{key} must be a list of names")
    return tuple(values)


def parse(doc: dict, catalog: Catalog) -> Profile:
    if not isinstance(doc, dict) or not isinstance(doc.get("system"), dict):
        raise ProfileError("profile needs a top-level 'system' mapping")
    s = doc["system"]
    for key in ("name", "owner", "description"):
        if not isinstance(s.get(key), str) or not s[key].strip():
            raise ProfileError(f"system.{key} is required")
    outputs = _choices(s, "outputs", OUTPUTS)
    if not outputs:
        raise ProfileError("system.outputs needs at least one output type")
    evidence: dict[str, Evidence] = {}
    for sub, ev in (doc.get("evidence") or {}).items():
        if sub not in catalog.subcategories:
            raise ProfileError(f"evidence for unknown AI RMF subcategory {sub!r}")
        if not isinstance(ev, dict) or ev.get("status") not in STATUS:
            raise ProfileError(f"evidence[{sub!r}].status must be one of {', '.join(STATUS)}")
        evidence[sub] = Evidence(ev["status"], str(ev.get("ref") or ""))
    return Profile(
        name=s["name"].strip(),
        owner=s["owner"].strip(),
        description=" ".join(s["description"].split()),
        users=_choice(s, "users", USERS),
        autonomy=_choice(s, "autonomy", AUTONOMY),
        model_source=_choice(s, "model_source", MODEL_SOURCE),
        outputs=outputs,
        data_classes=_choices(s, "data_classes", DATA_CLASSES),
        general_purpose=_flag(s, "general_purpose"),
        fine_tuned=_flag(s, "fine_tuned"),
        decisions_about_people=_flag(s, "decisions_about_people"),
        internet_access=_flag(s, "internet_access"),
        tools_can_change_data=_flag(s, "tools_can_change_data")
        if "tools_can_change_data" in s
        else False,
        tools=_strings(s, "tools"),
        retrieval=_strings(s, "retrieval"),
        evidence=evidence,
    )


def load(path: Path, catalog: Catalog) -> Profile:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ProfileError(f"{path}: not valid YAML ({exc})") from exc
    return parse(doc, catalog)
