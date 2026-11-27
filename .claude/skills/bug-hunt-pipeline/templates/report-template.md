# <short bug title>

Submit at: https://bughunters.google.com/report/vrp (select Chrome VRP).
**Draft only. The reporter submits it under their own Google account. Do not
commit a filled copy of this template to a public repository.**

## Version / OS
- Chrome/Chromium version: <exact version + channel>
- OS: <OS + version>
- Bisected to: <commit range, if known>

## Summary
<What the bug is, where, what an attacker gets. Only what the PoC shows.>

## Severity (self-assessed, docs/security/severity-guidelines.md)
- Proposed: <S0 / S1 / S2 / S3>
- Justification: <matching guideline bullet; mitigating factors considered
  (UI-only, profile destruction, MiraclePtr, disabled feature flag)>

## Root cause
- <path:line>, with the relevant lines quoted.

## Proof of Concept
- Attached as `poc.html` (or `index.html`), minimized.
- No Python as root; helper servers in Python only; no links as PoCs.
- Compromised-renderer simulation: MojoJS preferred; otherwise a git patch
  with a clear base commit, process-guarded, no extraneous logging.

## Reproduction steps
1. <step>
2. Observed: <crash / behavior>

```
<ASan / crash output, verbatim>
```

## Impact
<What is demonstrated, not what further chained bugs might enable.>
