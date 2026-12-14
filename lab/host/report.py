#!/usr/bin/env python3
"""Turn a lab results.json into a Markdown report.

Run with:  python -I lab/host/report.py results.json [-o report.md]

The results file comes from the guest. Treat it as untrusted data: this script only
parses JSON, checks types, limits sizes and escapes text for Markdown. It runs nothing.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
FLAGGED = ("suspicious", "malicious")
MALICIOUS_SETS = ("malware",)
RANSOM_SETS = ("ransom", "ransom-real")


def esc(v: object, limit: int = 80) -> str:
    s = "" if v is None else str(v)
    s = "".join(c if c.isprintable() else "?" for c in s)
    s = s.replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace("\n", " ")
    return s if len(s) <= limit else s[: limit - 3] + "..."


def num(v: object) -> float | None:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def pct(n: int, d: int) -> str:
    return "n/a (no samples)" if d == 0 else f"{100.0 * n / d:.1f}% ({n}/{d})"


def load(path: Path) -> dict:
    if path.stat().st_size > MAX_BYTES:
        raise SystemExit(f"error: {path} is larger than {MAX_BYTES} bytes")
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise SystemExit("error: not a lab results file (schema 1)")
    for key in ("scan", "guard", "errors"):
        if not isinstance(data.get(key, []), list):
            raise SystemExit(f"error: '{key}' must be a list")
    return data


def rows(data: dict, key: str) -> list[dict]:
    return [r for r in data.get(key, []) if isinstance(r, dict)]


def compute(data: dict) -> dict:
    scan = rows(data, "scan")
    guard = rows(data, "guard")
    mal = [r for r in scan if r.get("set") in MALICIOUS_SETS]
    clean = [r for r in scan if r.get("set") == "clean"]
    mal_hit = [r for r in mal if r.get("verdict") in FLAGGED]
    fp = [r for r in clean if r.get("verdict") in FLAGGED]
    static_ransom = [r for r in scan if r.get("set") in RANSOM_SETS]
    guard_hit = [g for g in guard if g.get("detected") is True]
    lost = sum(int(g["files_lost"]) for g in guard if isinstance(g.get("files_lost"), int))
    total = sum(int(g["files_total"]) for g in guard if isinstance(g.get("files_total"), int))
    rec_runs = [g for g in guard if isinstance(g.get("files_recovered"), int) and isinstance(g.get("files_lost"), int)]
    lost_rec = sum(int(g["files_lost"]) for g in rec_runs)
    recovered = sum(min(int(g["files_recovered"]), int(g["files_lost"])) for g in rec_runs)
    ttd = [t for t in (num(g.get("time_to_detect_s")) for g in guard_hit) if t is not None]
    return dict(mal=mal, mal_hit=mal_hit, clean=clean, fp=fp, static_ransom=static_ransom,
                guard=guard, guard_hit=guard_hit, lost=lost, total=total, rec_runs=rec_runs,
                lost_rec=lost_rec, recovered=recovered, ttd=ttd)


def render(data: dict) -> str:
    m = compute(data)
    out: list[str] = []
    out.append("# Waregone lab report\n")
    out.append(f"- Guest: {esc(data.get('guest_os'))}")
    out.append(f"- Waregone: {esc(data.get('wg_version'))}")
    out.append(f"- Run: {esc(data.get('started'))} to {esc(data.get('finished'))}")
    out.append(f"- Real malware run: {'YES' if data.get('real_run') else 'no (benign set)'}\n")

    out.append("## Summary\n")
    out.append("| Measure | Result |\n|---|---|")
    out.append(f"| Detection rate (scan, malware set) | {pct(len(m['mal_hit']), len(m['mal']))} |")
    out.append(f"| Detection rate (guard, ransom samples) | {pct(len(m['guard_hit']), len(m['guard']))} |")
    out.append(f"| False positives (clean set) | {pct(len(m['fp']), len(m['clean']))} |")
    if m["ttd"]:
        s = sorted(m["ttd"])
        out.append(f"| Time to detect (guard), median / max | {s[len(s)//2]:.2f} s / {s[-1]:.2f} s |")
    else:
        out.append("| Time to detect (guard) | n/a |")
    out.append(f"| Files lost during guard runs | {pct(m['lost'], m['total'])} |")
    if m["rec_runs"]:
        out.append(f"| Recovery rate (lost files recovered) | {pct(m['recovered'], m['lost_rec'])} |")
    else:
        out.append("| Recovery rate | n/a (no recovery command was used) |")
    out.append("")

    out.append("## Scan results\n")
    out.append("| Set | Sample | Verdict | Score | Scan time (ms) | SHA-256 |\n|---|---|---|---|---|---|")
    for r in rows(data, "scan"):
        out.append(f"| {esc(r.get('set'), 20)} | {esc(r.get('name'))} | {esc(r.get('verdict'), 20)} | "
                   f"{esc(r.get('score'), 10)} | {esc(r.get('scan_ms'), 12)} | {esc(str(r.get('sha256'))[:16], 16)} |")
    if m["guard"]:
        out.append("\n## Guard results (ransom samples)\n")
        out.append("| Sample | Detected | Event | Time to detect (s) | Files lost | Files recovered | Timed out |\n|---|---|---|---|---|---|---|")
        for g in m["guard"]:
            out.append(f"| {esc(g.get('name'))} | {'yes' if g.get('detected') is True else 'NO'} | "
                       f"{esc(g.get('event_kind'), 24)} | {esc(g.get('time_to_detect_s'), 12)} | "
                       f"{esc(g.get('files_lost'), 8)}/{esc(g.get('files_total'), 8)} | "
                       f"{esc(g.get('files_recovered'), 8)} | {'yes' if g.get('timed_out') else 'no'} |")
    missed = [r for r in m["mal"] if r.get("verdict") not in FLAGGED]
    if missed or m["fp"]:
        out.append("\n## Misses and false positives\n")
        for r in missed:
            out.append(f"- MISSED: {esc(r.get('name'))} ({esc(str(r.get('sha256'))[:16], 16)})")
        for r in m["fp"]:
            out.append(f"- FALSE POSITIVE: {esc(r.get('name'))}: {esc('; '.join(str(x) for x in (r.get('reasons') or [])[:3]), 120)}")
    errs = [e for e in data.get("errors", []) if isinstance(e, str)]
    if errs:
        out.append("\n## Errors in the guest\n")
        out += [f"- {esc(e, 200)}" for e in errs[:50]]
    out.append("\nA verdict of suspicious or malicious counts as detected. "
               "The recovery rate counts only files that the guard runs lost.")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", type=Path)
    ap.add_argument("-o", "--out", type=Path)
    a = ap.parse_args(argv)
    try:
        text = render(load(a.results))
    except (OSError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.out:
        a.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
