# Hunt Log — <date> — <surface slug>

**Surface:** <directory/component>
**Trigger:** <why this surface>
**SECURITY.md checked:** <yes/no, what it rules out>

## Stage 1 — triage_scan.py summary

<pattern counts, files/hits, filters used>

## Stage 2 — manual read results

| Candidate (file:line) | Pattern | Verdict | Reason |
|---|---|---|---|
| path/to/file.cc:123 | raw-memcpy | DRY | dest sized exactly to copy length on line 120 |

## Stage 3 — repro attempts (only candidates that survived Stage 2)

### <candidate>
- Hypothesis: <attacker input> -> <code path> -> <unsafe op>
- Repro method: <FUZZ_TEST / unit test / MojoJS>
- Result: <ASan trace / no crash after N / blocked on X>

## Verdict

**<DRY | UNCONFIRMED | SUBMITTABLE>** — <summary>
(SUBMITTABLE/promising UNCONFIRMED: details go to private storage, not here.)

## Open leads

<resumable next steps>
