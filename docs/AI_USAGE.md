# AI Usage Log

The course permits AI assistants if their use is listed and every line can be
explained by the team. This file records the tools and the purpose per phase.

## Phase 0 — Scaffolding (2026-12-08)

**Tool used:** AI coding assistant (DeepSeek V4.1 Flash via OpenCode).

**What the AI was used for**

- Drafting the phase plan and the repository/P0 checklist from AGENTS.md and
  `docs/CSE242_CourseProject.pdf`.
- Drafting `pyproject.toml`, `.gitignore`, `README.md`, `LICENSE` and the CI
  workflow.
- Drafting the AST rule checker and its synthetic-snippet tests in
  `tests/test_rules.py` / `tests/rules_checker.py`.
- Drafting the initial `docs/DECISIONS.md` and this usage log.

**What the AI was not used for**

- No cryptographic algorithm was implemented in P0.
- No official test vector was invented, altered or hard-coded to pass a test.
- No reference-library code was copied into `cse242crypto/`.

**Verification performed**

- The test-first run showed the expected failures because the rule checker was
  still a stub, then passed after the checker was implemented.
- `python -m pytest -q` and `python -m pytest -q tests/test_rules.py` were run
  on the local interpreter.

**Team follow-up**

Every team member must be able to explain the rule checker, the packaging
decisions and the CI workflow during the oral demo. The AI output is treated as
a draft, not as an authoritative source.
