# Hunt Log — 2026-10-26 — broad first-party sweep (v1 scanner)

(Restored 2026-11-27 after the original was lost with an uncommitted container.)

**Surface:** whole first-party tree, excluding `third_party/`, `out/`, `build/`.
115,217 files.

## Stage 1
v1: 28,134 hits (unretained 22,862; mojo-raw-ptr-field 2,384;
narrowing-size-cast 1,417; raw-memcpy 1,396; manual-ptr-arith 75).
Kept memcpy / ptr-arith / narrowing-cast, dropped tests → 1,631, ranked by
parser/IPC path + privileged dir.

## Stage 2

| Candidate | Pattern | Verdict | Reason |
|---|---|---|---|
| mojo/core/ipcz_driver/transport.cc:485-492 | manual-ptr-arith | DRY | `data_capacity < required_num_bytes` rejected before the `UNSAFE_TODO` spans are built. |
| mojo/core/ipcz_driver/mojo_message.cc:142 | raw-memcpy | DRY | Dest is `new uint8_t[num_bytes]`, copy is `num_bytes`. |
| mojo/core/ipcz_driver/mojo_message.cc:451 | raw-memcpy | DRY | Capacity checked against required size above. |
| sandbox/win/src/sharedmem_ipc_server.cc:277 | raw-memcpy | DRY | Fixed `sizeof` struct copy. |
| sandbox/win/src/sharedmem_ipc_server.cc:282 | raw-memcpy | DRY | `output_size` from `CrossCallParamsEx::CreateFromBuffer`, validated `<= buffer_size` by `IsSizeWithinRange`, re-validated after copy (TOCTOU guard). |
| sandbox/win/src/sharedmem_ipc_server.cc:319 | raw-memcpy | DRY | Fixed `sizeof` struct copy. |
| extensions/browser/api/socket/udp_socket.cc:237 | raw-memcpy | DRY | Dest `IOBufferWithSize(data.size())`, copy `data.size()`. |
| components/services/font/font_service_app.cc:170,172 | narrowing-size-cast | DRY | `id_number < paths_.size()` checked with a release-mode `if`. |
| net/http/http_stream_parser.cc:271 | narrowing-size-cast | DRY | Size fits `int` by construction; `CHECK`s around the copy. |
| net/http/http_stream_parser.cc:1235 | narrowing-size-cast | DRY | Explicit output-size check, writes via `base::SpanWriter`. |

## Verdict
**DRY**: 10/10 read. 0 submittable, 0 unconfirmed.

## Lessons folded into v2 scanner
- `UNSAFE_TODO` sites were all already bounds-reviewed → now scored -2.
- Files with `#pragma allow_unsafe_buffers` are un-migrated → now scored +2.
