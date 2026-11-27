# Hunt Log — 2026-10-26 — extensions/browser/api/messaging

(Restored 2026-11-27 after the original was lost with an uncommitted container.)

**Surface:** `extensions/browser/api/messaging/` (17 files, 4416 lines),
browser-process plumbing for web page / content script ↔ extension Mojo
`MessagePort`s. Rule-of-2 pressure: renderer-originated IPC in C++ at browser
privilege.
**SECURITY.md checked:** none in this directory or parents.

## Stage 1
v1 scanner: 17 files, 4 hits, all `unretained`, all in
`extension_message_port.cc` (lines 256, 265, 504, 549).

## Stage 2

| Candidate | Pattern | Verdict | Reason |
|---|---|---|---|
| extension_message_port.cc:256 | unretained | DRY | `Unretained(port.get())` is the disconnect handler of a receiver stored in that port's own `frames_` map; the receiver dies with its owner, so the callback cannot outlive it. |
| extension_message_port.cc:265 | unretained | DRY | Same idiom, `service_workers_` receiver. |
| extension_message_port.cc:504 | unretained | DRY | `Unretained(this)` disconnect handler on `frames_[frame_token]`, a member of `this`. |
| extension_message_port.cc:549 | unretained | DRY | Same idiom, `service_workers_[worker]`. |

## Verdict
**DRY**: 0 submittable, 0 unconfirmed.

## Open leads
- The self-owned-receiver `Unretained` idiom is now filtered out by the v2
  scanner.
- Not covered by regex: does the browser validate renderer-supplied
  `channel_name` / `source` in `MessageService::OpenChannel*` before trusting
  them? Needs a manual dataflow read.
