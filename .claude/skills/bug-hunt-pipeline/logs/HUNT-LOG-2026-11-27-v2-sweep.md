# Hunt Log — 2026-11-27 — v2 ranked sweep (first-party + Blink)

**Surface:** whole first-party tree (93,231 files), now *including*
`third_party/blink`, `third_party/ipcz`, `third_party/liburlpattern`, which
`build/config/unsafe_buffers_paths.txt` treats as first-party. v1 skipped all
of `third_party/`, so Blink (the largest renderer attack surface) had never
been scanned.
**Trigger:** user asked to keep going down the ranked list.

## Stage 1 — what the v2 scan showed

Buffer-op slugs (`raw-memcpy`, `manual-ptr-arith`, `unchecked-alloc-arith`):
**836 hits, 102 not wrapped in `UNSAFE_TODO`/`UNSAFE_BUFFERS`, 65 of those
outside `tools/`** (dev tooling, not shipped). Narrowing casts: 1,124.

Findings about the codebase that changed the approach:
- Span migration is essentially complete: `#pragma allow_unsafe_buffers`
  survives in only a handful of first-party files, so "un-migrated legacy" is
  no longer a useful ranking signal.
- Because the clang plugin rejects raw buffer ops in enforced paths, an
  *unmarked* buffer op is the real "nobody re-reviewed this" signal. Score
  alone isn't (corrected mid-session: gpu/ hits scored +0 because +2 path
  bonus offset the -2 UNSAFE_TODO penalty, so "score ≥ 0" ≠ "unmarked").

Scanner fixes made this session (all verified by re-running):
1. Walk includes first-party `third_party/` dirs (Blink, ipcz, liburlpattern).
2. `UNSAFE_BUFFERS` treated like `UNSAFE_TODO`.
3. Multi-line `UNSAFE_TODO({ ... })` / `UNSAFE_BUFFERS({ ... })` blocks
   detected (missed `audio_data.cc:601` and `pdf/paint_manager.cc:544`).
4. `#include` / block-comment lines skipped (`#include <string.h> // memcpy`
   false positives).
5. `--limit 0` now means unlimited (v1 printed nothing).

## Stage 2 — manual read results

| Candidate | Pattern | Verdict | Reason |
|---|---|---|---|
| gpu/command_buffer/service/gles2_cmd_decoder.cc:16342 | narrowing-size-cast | DRY | `level_size` is a validated non-negative `GLsizei` from `GetCompressedTexSizeInBytes`; total accumulates in `CheckedNumeric`. |
| extensions/browser/api/usb/usb_api.cc:187 | narrowing-size-cast | DRY | `length >= 0 && < kMaxTransferLength` checked before cast. |
| chrome/browser/nearby_sharing/instantmessaging/stream_parser.cc:45,51 | narrowing-size-cast | DRY | Worst case ends at `span().copy_prefix_from`, which CHECKs: controlled crash, not corruption. |
| third_party/blink/renderer/modules/webcodecs/audio_data.cc:601 (AudioData.copyTo) | raw-memcpy | DRY + hardening note | Dest size checked vs `CheckMul`-computed `allocationSize`; source bound CHECKed. See note below on `channel_count() - 1`. |
| third_party/blink/renderer/core/xml/xslt_unicode_sort.cc:246,306 | manual-ptr-arith | DRY | Shell sort: `j + incr <= i < len`, plus explicit `CHECK_LT(j + incr, nodeNr)`. |
| third_party/blink/renderer/core/css/robin_hood_map.h:107 | unchecked-alloc-arith | DRY | Constructed with constant 8; `Grow()` CHECK-fails before `num_buckets_` overflows. |
| third_party/blink/renderer/modules/webusb/usb_device.cc:498,578 | narrowing-size-cast | DRY | `ShouldRejectUsbTransferLength` rejects large buffers first; cast only feeds the result callback. |
| third_party/blink/renderer/core/xml/xslt_processor_libxslt.cc:153 | narrowing-size-cast | DRY | Chunks are `SharedBuffer` segments, nowhere near `INT_MAX`. |
| third_party/blink/renderer/core/xml/parser/xml_document_parser.cc:1698 | narrowing-size-cast | DRY | Buffer is a few bytes of decoded entity. |
| gpu/command_buffer/service/* (25 sites) | raw-memcpy | Deprioritized | All wrapped in `UNSAFE_TODO`; not individually read this pass. |
| components/crash/content/browser/crash_handler_host_linux.cc:166-390 (renderer → browser crash socket) | unchecked-alloc-arith / receive path | DRY | Fixed-size iovecs into fixed buffers; exact expected-size + truncation check; kernel-verified pid (`SCM_CREDENTIALS`); fd-count check. `new char[len+1]` lengths are browser-side strings, not renderer data. Renderer-controlled crash keys are consumed with an unterminated-entry guard (`breakpad_linux.cc:1144`); ASan report buffer explicitly NUL-terminated. |
| ui/file_manager/image_loader/piex/piex.cpp:21 | raw-memcpy | DRY | `EnsureData` is an overflow-safe `offset > size_ || size_ - offset < length` check. |
| ui/display/util/edid_parser.cc:485,541 | manual-ptr-arith | DRY | Loop checks `edid.size() >= offset + 18` per descriptor; reads bytes 5-17. |
| pdf/paint_manager.cc:544 | raw-memcpy | DRY | Explicit CHECKs on both src and dst ranges inside `UNSAFE_BUFFERS({`. |
| mojo/public/cpp/bindings/lib/send_validation_serialization.h:65 | raw-memcpy | DRY | Destination sized exactly to `size`. |

### Hardening note (not a bug): AudioData planar `channel_count() - 1`

`audio_data.cc:454` computes `max_plane_index = channel_count() - 1` for planar
formats with no local `channel_count > 0` guard. A 0-channel AudioData would
make the `planeIndex` check accept any value. Checked every producer:
- JS constructor rejects `numberOfChannels == 0` (line 263).
- `AudioDecoder` config rejects 0 channels (`audio_decoder.cc:216`); FFmpeg's
  `GetAudioBuffer` rejects `channels <= 0` and mid-stream channel changes.
  `MakeOutput` caps channels from above only.
- `MediaStreamTrackProcessor` buffers come from valid `AudioParameters` (≥1 ch).
- Deserialization only rewraps existing buffers.
- Even if reached, the downstream indexing is `std::vector` (hardened libc++
  → trap), i.e. a controlled crash.
Not reportable. Platform audio decoders (Android MediaCodec, macOS
AudioToolbox, Windows MF) were not audited for 0-channel output; a defensive
`channel_count() > 0` CHECK in `MakeOutput` would close it regardless.

## Stage 3 — repro attempts
Not entered; nothing survived Stage 2.

## Verdict
**DRY** — 15 candidate sites / ~40 lines read in depth, 0 submittable,
0 unconfirmed, 1 hardening note. Combined with prior sessions: every shipped,
unmarked buffer op in the high-score set has now been read.

## Open leads
1. **Static grep is exhausted for buffer ops.** The remaining 65 unmarked
   non-tools hits are mostly `sizeof`-bounded struct clears. Further yield
   needs a different method:
   - Run a real `FUZZ_TEST` under ASan on a parser (needs a build host; this
     container has no `gn`/depot_tools).
   - Logic/IPC bugs (missing permission or origin checks in Mojo
     `*_impl.cc` handlers in `content/browser`), which regex can't see. Next
     step would be a "browser-side Mojo method that trusts a renderer-supplied
     origin/URL/ID" review, e.g. grep `ReportBadMessage`-free handlers.
2. GPU service `UNSAFE_TODO` memcpy sites (25) were deprioritized, not read.
   Their size arguments derive from command-buffer data; worth one pass.
3. Platform audio decoders: confirm none can emit 0-channel buffers.
