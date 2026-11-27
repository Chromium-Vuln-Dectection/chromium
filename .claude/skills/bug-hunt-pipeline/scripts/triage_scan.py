#!/usr/bin/env python3
"""Heuristic static triage scanner (v2) for the bug-hunt-pipeline skill.

NOT a vulnerability detector. It greps a path for patterns that are
*sometimes* associated with memory-safety bugs in Chromium C++, scores each
hit, and prints a ranked reading list for Stage 2 manual review. Expect most
hits to be safe.

Usage:
    python3 triage_scan.py <path> [--min-score N] [--limit N] [--slug S,...]
    --limit 0 means unlimited.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass

PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("unretained", re.compile(r"base::Unretained\("),
     "base::Unretained bypasses lifetime checking (docs/security/checklist.md)."),
    ("raw-memcpy", re.compile(r"\b(memcpy|memmove|memset)\s*\("),
     "Raw buffer op; check the length is bounded by the destination size."),
    ("manual-ptr-arith", re.compile(r"\breinterpret_cast<[^>]*\*>\s*\([^)]*\+"),
     "Pointer arithmetic via reinterpret_cast instead of base::span."),
    ("narrowing-size-cast",
     re.compile(r"static_cast<\s*(int|int32_t|uint32_t|uint16_t|short|int16_t|"
                r"uint8_t)\s*>\s*\([^)]*(\.size\(\)|length|_len\b|_size\b)"),
     "Narrowing cast of a size; check truncation if the size is "
     "attacker-influenced."),
    ("unchecked-alloc-arith", re.compile(r"\bnew\s+\w[\w:<>]*\s*\[[^\]]*[*+][^\]]*\]"),
     "Array-new with arithmetic in the size; check for integer overflow."),
    ("raw-index-from-input",
     re.compile(r"\[\s*\w*(index|idx|offset|pos)\w*\s*\]\s*=[^=]"),
     "Write through an index variable; check it is bounds-checked."),
]

EXCLUDE_DIRS = {"third_party", "out", "build", ".git", "node_modules",
                "test", "tests", "testing", "test_support", "fuzzers"}
FIRST_PARTY_THIRD_PARTY = {"blink", "ipcz", "liburlpattern"}
EXCLUDE_FILE_RE = re.compile(
    r"(_test|_unittest|_browsertest|_fuzzer|_fuzztest|_perftest|"
    r"_test_util|_test_utils|_mock|fake_|mock_|test_)\w*\.(cc|h|mm|cpp)$|"
    r"^(fake|mock|test)_")
PRIORITY_PATH_RE = re.compile(
    r"(pars|decod|codec|media|font|image|pdf|extension|mojom|ipc|network|net/|"
    r"clipboard|download|webgl|gpu|html|css|url|zip|archive|xml|json|"
    r"serializ|deserializ|protocol|websocket|quic|spdy|http)", re.I)
PRIV_DIR_RE = re.compile(
    r"^(content/browser|content/gpu|content/utility|chrome/browser|"
    r"chrome/utility|extensions/browser|services/|gpu/|net/|mojo/|ipc/|"
    r"components/[^/]+/(browser|core|content/browser))")
UNSAFE_PRAGMA = "#pragma allow_unsafe_buffers"
SELF_OWNED_RE = re.compile(r"set_(disconnect|connection_error)_handler\(|"
                           r"set_disconnect_with_reason_handler\(")
LIFETIME_COMMENT_RE = re.compile(r"//.*(unretained|safe|outlive|owns|owned|lifetime)", re.I)


@dataclass
class Hit:
    path: str
    line_no: int
    slug: str
    reason: str
    line: str
    score: int
    notes: str


def _rel(path: str) -> str:
    return path[2:] if path.startswith("./") else path


UNSAFE_BLOCK_OPEN_RE = re.compile(r"UNSAFE_(TODO|BUFFERS)\(\s*\{")


def _in_unsafe_block(lines: list[str], i: int, lookback: int = 40) -> bool:
    """True if line i sits inside a multi-line `UNSAFE_TODO({ ... })` block.

    Stops at the first `});` (end of an earlier block); a bare `}` may just
    close a switch/if inside the block, so it does not stop the search.
    """
    for j in range(i - 1, max(-1, i - lookback - 1), -1):
        if UNSAFE_BLOCK_OPEN_RE.search(lines[j]):
            return True
        if lines[j].strip().startswith("});"):
            return False
    return False


def scan_file(path: str) -> list[Hit]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []
    rel = _rel(path)
    legacy = any(UNSAFE_PRAGMA in l for l in lines[:60])
    base = (1 if PRIORITY_PATH_RE.search(rel) else 0) + \
           (1 if PRIV_DIR_RE.search(rel) else 0) + (2 if legacy else 0)
    hits: list[Hit] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(("//", "#include", "*", "/*")):
            continue
        for slug, pattern, reason in PATTERNS:
            if not pattern.search(line):
                continue
            window = "".join(lines[max(0, i - 3):i + 1])
            notes = []
            score = base
            if slug == "unretained":
                if SELF_OWNED_RE.search(window) or LIFETIME_COMMENT_RE.search(window):
                    continue  # self-owned receiver idiom / justified
            if ("UNSAFE_TODO" in window or "UNSAFE_BUFFERS" in window or
                    _in_unsafe_block(lines, i)):
                score -= 2
                notes.append("UNSAFE_TODO")
            if legacy:
                notes.append("allow_unsafe_buffers")
            hits.append(Hit(rel, i + 1, slug, reason, stripped, score,
                            ",".join(notes)))
    return hits


def walk(root: str, exts: set[str]) -> list[str]:
    if os.path.isfile(root):
        return [root]
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        if os.path.basename(dirpath) == "third_party":
            # Most of third_party/ is vendored code, but these are Chromium's
            # own code and are span-enforced as first-party
            # (build/config/unsafe_buffers_paths.txt).
            dirnames[:] = [d for d in dirnames if d in FIRST_PARTY_THIRD_PARTY]
            continue
        dirnames[:] = [d for d in dirnames
                       if d not in EXCLUDE_DIRS or d == "third_party"]
        for fn in filenames:
            if fn.rsplit(".", 1)[-1] in exts and not EXCLUDE_FILE_RE.search(fn):
                files.append(os.path.join(dirpath, fn))
    return files


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path")
    ap.add_argument("--ext", default="cc,cpp,h,hpp,mm")
    ap.add_argument("--limit", type=int, default=200, help="0 = unlimited")
    ap.add_argument("--min-score", type=int, default=-99)
    ap.add_argument("--slug", default="", help="comma-separated slugs to keep")
    args = ap.parse_args(argv)

    keep = set(filter(None, args.slug.split(",")))
    files = walk(args.path, set(args.ext.split(",")))
    hits = []
    for f in files:
        for h in scan_file(f):
            if h.score >= args.min_score and (not keep or h.slug in keep):
                hits.append(h)
    hits.sort(key=lambda h: (-h.score, h.path, h.line_no))

    print(f"# triage_scan v2: {len(files)} files, {len(hits)} ranked hits\n")
    counts: dict[str, int] = {}
    for h in hits:
        counts[h.slug] = counts.get(h.slug, 0) + 1
    for slug, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {slug}: {n}")
    print()
    shown = hits if args.limit == 0 else hits[:args.limit]
    for h in shown:
        tag = f" ({h.notes})" if h.notes else ""
        print(f"{h.score:+d} {h.path}:{h.line_no} [{h.slug}]{tag}")
        print(f"    {h.line}")
    if len(shown) < len(hits):
        print(f"\n... {len(hits) - len(shown)} more (raise --limit)")
    print("\nCandidates for Stage 2 manual read, not findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
