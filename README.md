# AI risk assessor

Turns a short YAML description of an AI system into a risk register, a gap list and a one-page report, built on the **NIST AI Risk Management Framework (AI RMF 1.0, NIST AI 100-1)** and its **Generative AI Profile (NIST AI 600-1)**.

It answers three questions a CISO or ISSO gets asked about any AI deployment:

1. **Which generative AI risks apply to this system, and why?** It covers the 12 risks NIST defines in AI 600-1, such as confabulation, data privacy, information security and value chain. Each rating lists the profile facts it used.
2. **How bad are they after the controls we can show evidence for?** Inherent and residual scores use a 5x5 likelihood-by-impact scale. Each risk gets an acceptance band and the role that would have to sign off.
3. **What do we fix first?** The tool ranks the AI RMF outcomes with no evidence, weighted by how much risk they would reduce. Each one comes with NIST's own suggested actions for it.

## Why the framework text is trustworthy

The framework text is extracted from the NIST PDFs rather than written from memory. The PDF SHA-256 hashes are recorded in `data/`.

| File | Contents | Source |
|---|---|---|
| `data/ai_rmf_1_0.json` | 4 functions, 19 categories, 72 subcategories, verbatim | AI 100-1, Tables 1-4 |
| `data/nist_ai_600_1.json` | 12 GAI risks with definitions; 211 suggested actions with their subcategory and risk tags | AI 600-1, Sections 2-3 |

The loader refuses to run if the counts or cross-references stop matching the documents: 19/18/22/13 subcategories per function, every action pointing at a real subcategory, and every risk tag being one of the 12.

## What is the tool's method, not NIST's

NIST names the risks and suggests actions. It does not score anything. The rest of this tool is method, and both the code and the report say so.

- **Applicability rules and starting scores.** Rules live in `engine.py`, one per risk, in plain Python. For example, data privacy applies when the system processes PII, PHI or PCI data. Likelihood rises if the system retrieves internal content or external users can query it, and impact rises for health or card data.
- **Residual likelihood.** This is inherent likelihood x (1 - 0.5 x evidence coverage), rounded up. Coverage is the share of the AI RMF outcomes linked to that risk that have evidence: implemented counts 1, partial 0.5. Evidence is self-reported and the tool does not verify it.
- **SP 800-53 Rev. 5 controls.** Each risk lists Moderate-baseline controls to plan around. These are the author's proposals, not an official NIST crosswalk.
- **Bands and approvers.** These are defaults from the risk appetite statement (REF-01-002) in the author's [cybersecurity program library](https://github.com/sbsmith340/cybersecurity-program-library): A 1-4, B 5-9, C 10-16, D 20-25.

## Run it

```bash
pip install -r requirements.txt
PYTHONPATH=src python -m ai_risk_assessor catalog
PYTHONPATH=src python -m ai_risk_assessor assess examples/reference-copilot.yaml --out out
```

The output is `out/report.md`, `out/risk_register.csv`, `out/risk_register.json` and `out/gaps.csv`. CSV text cells are escaped against spreadsheet formula injection.

## Example

`examples/reference-copilot.yaml` describes a **fictional** internal chat copilot for "Reference Enterprise", the hypothetical company used across the author's CISO program library. It's an internal, advisory copilot on a third-party API, with access to confidential data and PII and a read-only intranet search tool. Its generated output is in `examples/output/`:

- 9 of the 12 GAI risks apply. Data privacy, information security and value chain land in band C, which needs CEO acceptance in the default bands.
- Environmental impact, harmful bias and obscene content do not apply, and the report says which profile fact ruled each one out.
- The top gaps are MEASURE 2.6 (safety evaluation), then MANAGE 2.2 and MANAGE 3.2 (sustaining and monitoring deployed and pre-trained models), then GOVERN 6.1/6.2 (third-party AI risk and contingency).

Change `users` to `external`, `autonomy` to `autonomous` or `tools_can_change_data` to `true`, and the register moves the way you would expect. The tests check this.

## Tests

`pytest tests/` runs 36 offline tests:
- catalog counts and verbatim spot checks against NIST wording
- profile validation
- every band boundary and every possible 5x5 score
- applicability and scoring direction
- residual math
- suggested actions belonging to open gaps
- formula-injection escaping
- CLI end to end

## How this was built

I built this in my multi-agent AI lab, with Claude Code doing most of the implementation. I set the scope, chose the scoring method and reviewed every change. The guardrails are the point: the framework text is extracted from NIST's PDFs rather than written from memory, and CI on every push runs the 36 tests, the catalog check and the example assessment.

## Limits

- A scoring aid for planning and prioritization, not an audit. It does not test the AI system, and evidence statuses are whatever the assessor enters.
- Covers generative AI risks from AI 600-1. Predictive or classical ML systems are better assessed against AI RMF 1.0 directly.
- The example profile and its evidence references are fictional.
