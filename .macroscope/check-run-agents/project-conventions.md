---
title: Project Conventions
model: gpt-6-1-sol
reasoning: low
input: incremental
tools:
  - browse_code
  - modify_pr
include:
  - "**/*.rs"
exclude:
  - "**/tests/**/*.rs"
  - "vendor/**"
requires:
  - Check
maxBudgetPerRun: 5
maxBudgetPerPR: 25
conclusion: neutral
showToolCalls: true
---

# Project conventions review

- Missing or disabled storage fails closed; code never substitutes another account, backend or provider.
- An old object is read through its trusted record, not today's write settings.
- A catalogue change has PostgreSQL and D1 migrations, and no new optimisation targets D1.
- The `velmora` crate holds no product-specific rule.
- No `unwrap()` or `unsafe` in non-test code.
- No credential, provider name or production value in code, tests or logs.
