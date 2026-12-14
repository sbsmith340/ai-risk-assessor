# AI risk assessment: Reference Enterprise internal copilot

Owner: Data Governance Lead | Assessed: 2026-12-14 | Frameworks: NIST AI RMF 1.0 (AI 100-1), Generative AI Profile (AI 600-1)

> Chat assistant for employees that answers questions from the intranet and policy library and drafts documents and code. Uses a third-party hosted model through an enterprise API agreement; staff review every output before use.

## Summary

9 of 12 generative AI risks apply. Residual bands: A 1, B 5, C 3, D 0.

Needs executive attention: Data Privacy (residual 16, band C); Information Security (residual 16, band C); Value Chain and Component Integration (residual 12, band C).

## Risk register

| ID | GAI risk | L x I (inherent) | Evidence coverage | Residual | Band | Accept by |
|---|---|---|---|---|---|---|
| AIR-01 | Data Privacy | 4 x 4 = 16 | 21% | 16 | C | CEO on Security Governance Committee recommendation |
| AIR-02 | Information Security | 4 x 4 = 16 | 14% | 16 | C | CEO on Security Governance Committee recommendation |
| AIR-03 | Value Chain and Component Integration | 3 x 4 = 12 | 22% | 12 | C | CEO on Security Governance Committee recommendation |
| AIR-04 | Confabulation | 4 x 2 = 8 | 0% | 8 | B | CISO |
| AIR-05 | Human-AI Configuration | 3 x 2 = 6 | 12% | 6 | B | CISO |
| AIR-06 | Information Integrity | 3 x 2 = 6 | 10% | 6 | B | CISO |
| AIR-07 | Intellectual Property | 3 x 2 = 6 | 21% | 6 | B | CISO |
| AIR-08 | CBRN Information or Capabilities | 1 x 5 = 5 | 15% | 5 | B | CISO |
| AIR-09 | Dangerous, Violent, or Hateful Content | 2 x 2 = 4 | 14% | 4 | A | System Owner after ISSO review |

## Why each risk was rated as it was

**AIR-01 Data Privacy.** Processes PII, PHI or PCI data; retrieves from internal sources. Open AI RMF outcomes: 17 of 19. Proposed controls: AC-3, AC-4, AC-6, SC-8, SC-28, SI-12, AU-2, RA-3.

**AIR-02 Information Security.** Every GAI system adds attack surface (prompt injection, data and model theft); it calls tools, so retrieved content can inject instructions; holds confidential or personal data. Open AI RMF outcomes: 23 of 25. Proposed controls: AC-3, AC-6, CM-7, SC-7, SI-10, SI-4, RA-5, AU-12, SA-11.

**AIR-03 Value Chain and Component Integration.** Relies on third-party models or data; sensitive data flows to the component. Open AI RMF outcomes: 14 of 16. Proposed controls: SR-3, SR-5, SR-6, SA-4, SA-9, CM-8, RA-3.

**AIR-04 Confabulation.** Generates text or code. Open AI RMF outcomes: 14 of 14. Proposed controls: RA-3, SA-11, SA-5, PL-4, AT-2.

**AIR-05 Human-AI Configuration.** People act on model output. Open AI RMF outcomes: 29 of 32. Proposed controls: AT-2, AT-3, PL-4, SA-5.

**AIR-06 Information Integrity.** Its text informs others or decisions. Open AI RMF outcomes: 28 of 29. Proposed controls: SI-7, SI-4, SA-5.

**AIR-07 Intellectual Property.** Generated content can reproduce protected material. Open AI RMF outcomes: 15 of 17. Proposed controls: CM-10, SA-4, PL-4.

**AIR-08 CBRN Information or Capabilities.** General-purpose model that can be asked about anything. Open AI RMF outcomes: 15 of 17. Proposed controls: PL-4, RA-3, SI-4, AU-6.

**AIR-09 Dangerous, Violent, or Hateful Content.** Open-ended generation. Open AI RMF outcomes: 16 of 18. Proposed controls: PL-4, SI-4, AU-6, IR-4.

Not applicable to this profile:

- Environmental Impacts: condition not met: trains or fine-tunes models
- Harmful Bias or Homogenization: condition not met: affects people directly
- Obscene, Degrading, and/or Abusive Content: condition not met: generates imagery or open-ended content for external users

## AI RMF coverage by function

| Function | Implemented | Partial | Planned | No evidence |
|---|---|---|---|---|
| GOVERN | 2 | 3 | 0 | 14 |
| MAP | 1 | 1 | 1 | 15 |
| MEASURE | 0 | 1 | 1 | 20 |
| MANAGE | 0 | 0 | 1 | 12 |

## Top gaps to close

Weight is the sum of the residual scores of the applicable risks that the outcome supports, so it favours outcomes that reduce several large risks at once.

- **MEASURE 2.6** (no evidence, weight 79): The AI system is evaluated regularly for safety risks – as identified in the MAP function. The AI system to be deployed is demonstrated to be safe, its residual negative risk does not exceed the risk tolerance, and it can fail safely, particularly if made to operate beyond its knowledge limits. Safety metrics reflect system reliability and robustness, real-time monitoring, and response times for AI system failures.
- **MANAGE 2.2** (no evidence, weight 67): Mechanisms are in place and applied to sustain the value of deployed AI systems.
- **MANAGE 3.2** (no evidence, weight 63): Pre-trained models which are used for development are monitored as part of AI system regular monitoring and maintenance.
- **GOVERN 6.1** (partial, weight 62): Policies and procedures are in place that address AI risks associated with third-party entities, including risks of infringement of a third-party’s intellectual property or other rights.
- **GOVERN 6.2** (no evidence, weight 62): Contingency processes are in place to handle failures or incidents in third-party data or AI systems deemed to be high-risk.
- **MEASURE 2.3** (no evidence, weight 61): AI system performance or assurance criteria are measured qualitatively or quantitatively and demonstrated for conditions similar to deployment setting(s). Measures are documented.
- **MANAGE 3.1** (no evidence, weight 61): AI risks and benefits from third-party resources are regularly monitored, and risk controls are applied and documented.
- **MEASURE 2.7** (partial, weight 60): AI system security and resilience – as identified in the MAP function – are evaluated and documented.

## Method and limits

- Framework text, risk definitions and suggested-action links are NIST's, extracted from AI 100-1 and AI 600-1 (file hashes in `data/`).
- Applicability rules and starting scores are this tool's method; NIST does not score risks. Each rating lists the profile facts it used.
- Residual likelihood = inherent likelihood x (1 - 0.5 x evidence coverage), where coverage is the share of linked AI RMF outcomes with evidence (implemented 1, partial 0.5), rounded up so thin evidence does not lower a rating. Self-reported evidence is not verified by the tool.
- SP 800-53 control mappings are proposals for planning, not an official NIST crosswalk.
- Bands and acceptance authorities are configurable defaults, not a standard.
