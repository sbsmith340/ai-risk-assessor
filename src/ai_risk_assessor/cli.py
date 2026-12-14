"""Command line: ``python -m ai_risk_assessor assess PROFILE.yaml --out DIR``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import catalog as catalog_mod
from . import profile as profile_mod
from .engine import assess
from .report import gaps_csv, markdown, register_csv, register_json


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ai-risk-assessor", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("assess", help="assess an AI system profile")
    a.add_argument("profile", type=Path)
    a.add_argument("--out", type=Path, default=Path("out"))
    sub.add_parser("catalog", help="check the NIST catalogs and print counts")
    args = ap.parse_args(argv)

    try:
        cat = catalog_mod.load()
    except catalog_mod.CatalogError as exc:
        print(f"catalog error: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "catalog":
        print(
            f"AI RMF 1.0: {len(cat.categories)} categories, "
            f"{len(cat.subcategories)} subcategories; "
            f"AI 600-1: {len(cat.risks)} risks, {len(cat.actions)} suggested actions"
        )
        return 0
    try:
        prof = profile_mod.load(args.profile, cat)
    except (OSError, profile_mod.ProfileError) as exc:
        print(f"profile error: {exc}", file=sys.stderr)
        return 2
    result = assess(prof, cat)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "risk_register.csv").write_text(register_csv(result), encoding="utf-8")
    (args.out / "risk_register.json").write_text(register_json(result, cat), encoding="utf-8")
    (args.out / "gaps.csv").write_text(gaps_csv(result, cat), encoding="utf-8")
    (args.out / "report.md").write_text(markdown(result, cat), encoding="utf-8")
    top = result.entries[0] if result.entries else None
    print(
        f"{prof.name}: {len(result.entries)} risks apply"
        + (f"; highest residual {top.name} = {top.residual} (band {top.band})" if top else "")
        + f". Wrote {args.out}/report.md, risk_register.csv/.json, gaps.csv"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
