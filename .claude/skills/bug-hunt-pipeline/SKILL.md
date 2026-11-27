---
name: bug-hunt-pipeline
description: Static-analysis-first pipeline for hunting memory-safety and logic
  security bugs in Chromium and drafting VRP-ready reports. Use when asked to
  hunt for security vulnerabilities, triage a component for bugs, or prepare a
  Chrome VRP submission.
---

# Chromium bug-hunt pipeline

This pipeline exists to find *real, reproducible* bugs, not to generate
plausible-sounding prose. Chrome Security explicitly deprioritizes AI reports
that invent execution traces, cite nonexistent APIs, or claim a crash with no
stack trace (`docs/security/shepherding-ai-reports.md`,
`docs/security/ai-generated-security-bugs-faq.md`). Nothing is marked
SUBMITTABLE unless it clears the evidence bar in Stage 4.

**Never file a report.** Chrome VRP submissions go through
https://bughunters.google.com/report/vrp under the reporter's own Google
account. Stage 5 produces a draft and hands it to the user.

**Disclosure hygiene.** This directory is committed to a git branch that may be
public. DRY/UNCONFIRMED logs are fine to commit. Details of a SUBMITTABLE or
promising UNCONFIRMED bug (root cause, PoC, report draft) must NOT be committed
here; keep them in the user's private storage until Chrome has fixed and
disclosed the bug (14 weeks after fix). Commit only a one-line placeholder.

## Stage 0 — Pick a surface

Prefer Rule-of-2 tension (`docs/security/rule-of-2.md`): untrustworthy input
(web content, renderer-sent IPC/Mojo, file/network parsers) handled in C++ at
privilege (browser, GPU, network, utility services). Check for a `SECURITY.md`
in the target directory first; it can rule out whole bug classes.

## Stage 1 — Static triage scan

`python3 scripts/triage_scan.py <path> [--min-score N] [--limit N]`

Heuristic grep, not a detector. v2 scoring (higher = read first):
* +2 file opts out of span enforcement (`#pragma allow_unsafe_buffers`):
  un-migrated legacy code nobody re-reviewed during spanification.
* +1 path looks like parser/codec/IPC surface; +1 privileged-process dir.
* -2 hit is wrapped in `UNSAFE_TODO(...)`: a human already bounds-reviewed it
  during the span migration (both earlier sweeps found these 100% safe).
* `Unretained` is dropped when it is the self-owned-receiver idiom
  (bound inside `set_disconnect_handler`/`set_connection_error_handler`) or has
  a lifetime comment within 3 lines; both were 100% safe in earlier sweeps.
* Test/fuzzer files are excluded.

## Stage 2 — Manual read

Read the whole function. Trace where the attacker-controlled value enters
(which process, which message/parser). Check for an existing guard (bounds
check, CHECK, exact-size allocation, safe wrapper). Most die here: log DRY
with a one-line reason. Only an unbroken chain from attacker input to an unsafe
operation goes to Stage 3.

## Stage 3 — Concrete repro (required)

* Fuzzable entry point: write a `FUZZ_TEST` per `agents/skills/fuzzing/SKILL.md`
  and run it under ASan.
* Specific message sequence: smallest unit test or MojoJS PoC, per
  `docs/security/vrp-faq.md` (minimal, `poc.html`, no root Python, no
  "EXPLOIT SUCCEEDED" logging).
* No build environment / no crash: UNCONFIRMED, with exactly what's missing.

## Stage 4 — Classify and log

`logs/HUNT-LOG-<date>-<slug>.md` from `templates/hunt-log-template.md`:
* **DRY**: died in Stage 2/3, one-line reason recorded.
* **UNCONFIRMED**: plausible chain, no repro yet.
* **SUBMITTABLE**: reproducing PoC, and an ASan trace for memory bugs.

## Stage 5 — Draft the report (never auto-submit)

Fill `templates/report-template.md` using `docs/security/severity-guidelines.md`
and `docs/security/vrp-faq.md`. Store it privately (see Disclosure hygiene) and
tell the user to submit it themselves at
https://bughunters.google.com/report/vrp.
