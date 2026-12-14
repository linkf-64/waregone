#!/usr/bin/env python3
"""Waregone lab runner for a LINUX guest. Run it INSIDE the lab VM only.

    sudo python3 -I /mnt/wglab/guest/run_lab.py [--poweroff]

It reads the sample ISO (label WGLAB) and writes results.json to the results disk
(label WGRESULTS). It uses only the Python standard library.

What it does:
  1. Stops if the guest has a network interface other than lo.
  2. Copies wg and wg-agent from the ISO to a work folder.
  3. Scans every sample with `wg scan` and records verdict, score and scan time.
  4. For each ransom sample: makes a bait folder, starts wg-agent on it, runs the sample
     with a time limit, and records time to detect, files lost and files recovered.
  5. Writes results.json and powers off (with --poweroff).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

MARKER = ".wg-lab-testfolder"
DETECT_KINDS = ("mass_encryption", "canary_touched")
SET_ORDER = ("malware", "clean", "ransom", "ransom-real")


def log(msg: str) -> None:
    print(f"[lab {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_no_network() -> None:
    nics = [p.name for p in Path("/sys/class/net").iterdir() if p.name != "lo"]
    if nics:
        sys.exit(f"STOP: this guest has network interfaces {nics}. The lab VM must have none.")


def find_mount(label: str, given: str | None, write: bool) -> Path:
    if given:
        return Path(given)
    dev = subprocess.run(["blkid", "-L", label], capture_output=True, text=True).stdout.strip()
    if not dev:
        sys.exit(f"STOP: no disk with label {label}")
    mnt = Path("/mnt") / label.lower()
    mnt.mkdir(parents=True, exist_ok=True)
    opts = "rw,nosuid,nodev,noexec" if write else "ro,nosuid,nodev"
    r = subprocess.run(["mount", "-o", opts, dev, str(mnt)], capture_output=True, text=True)
    if r.returncode != 0 and "already mounted" not in r.stderr:
        sys.exit(f"STOP: cannot mount {dev}: {r.stderr.strip()}")
    return mnt


def run_wg(wg: Path, home: Path, target: Path) -> tuple[dict, float, int]:
    env = dict(os.environ, WAREGONE_HOME=str(home))
    t0 = time.perf_counter()
    r = subprocess.run([str(wg), "scan", "--json", "--all", "--no-clamav", str(target)],
                       capture_output=True, text=True, env=env, timeout=300)
    ms = (time.perf_counter() - t0) * 1000
    try:
        items = json.loads(r.stdout or "[]")
        item = items[0] if items else {}
    except json.JSONDecodeError:
        item = {}
    return item, ms, r.returncode


def extract(entry: dict, src_dir: Path, dest_dir: Path, password: str | None) -> Path | None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    src = src_dir / entry["file"]
    if entry.get("archived"):
        sevenz = shutil.which("7z") or shutil.which("7zz") or shutil.which("7za")
        if not sevenz:
            log("no 7z program in the guest; cannot unpack archives")
            return None
        r = subprocess.run([sevenz, "x", f"-p{password}", "-y", f"-o{dest_dir}", "--", str(src)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            log(f"7z failed for {entry['name']}: {r.stderr.strip()[:200]}")
            return None
    else:
        shutil.copyfile(src, dest_dir / entry["name"])
    out = dest_dir / entry["name"]
    return out if out.is_file() else None


def make_bait(bait: Path, count: int) -> dict[str, str]:
    """Make the bait folder. Return {relative path: sha256} of the files we made."""
    if bait.exists():
        shutil.rmtree(bait)
    (bait / "docs").mkdir(parents=True)
    (bait / MARKER).write_text("Waregone lab test folder. Safe to delete.\n")
    heads = {".txt": b"", ".csv": b"", ".md": b"", ".pdf": b"%PDF-1.4\n", ".rtf": b"{\\rtf1\\ansi\n"}
    exts = list(heads)
    baseline: dict[str, str] = {}
    for i in range(count):
        ext = exts[i % len(exts)]
        sub = "docs" if i % 2 else "."
        rel = Path(sub) / f"file{i:03d}{ext}"
        body = heads[ext] + (f"Lab bait file {i}. The quick brown fox jumps over the lazy dog.\n" * (20 + i * 3)).encode()
        p = bait / rel
        p.write_bytes(body)
        baseline[rel.as_posix()] = hashlib.sha256(body).hexdigest()
    return baseline


def count_lost(bait: Path, baseline: dict[str, str]) -> tuple[int, list[str]]:
    lost = [rel for rel, h in baseline.items()
            if not (bait / rel).is_file() or sha256_file(bait / rel) != h]
    return len(lost), lost


def count_recovered(bait: Path, out: Path, baseline: dict[str, str], lost: list[str]) -> int:
    pool = {sha256_file(p) for p in out.rglob("*") if p.is_file()} if out.exists() else set()
    n = 0
    for rel in lost:
        p = bait / rel
        if (p.is_file() and sha256_file(p) == baseline[rel]) or baseline[rel] in pool:
            n += 1
    return n


class Agent:
    def __init__(self, wg_agent: Path, home: Path, bait: Path, log_file: Path):
        self.exe, self.home, self.bait = wg_agent, home, bait
        self.env = dict(os.environ, WAREGONE_HOME=str(home))
        self.log = log_file.open("ab")
        self.proc: subprocess.Popen | None = None

    def cmd(self, *args: str, timeout: int = 20) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.exe), *args], capture_output=True, text=True,
                              env=self.env, timeout=timeout)

    def start(self) -> bool:
        self.home.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            [str(self.exe), "run", "--path", str(self.bait), "--response", "kill", "--quiet"],
            env=self.env, stdout=self.log, stderr=self.log)
        for _ in range(60):
            time.sleep(0.5)
            if self.proc.poll() is not None:
                return False
            try:
                if self.cmd("status", "--json").returncode == 0:
                    time.sleep(1.5)  # let the canary files appear
                    return True
            except subprocess.TimeoutExpired:
                pass
        return False

    def events(self, after: int) -> list[dict]:
        try:
            r = self.cmd("alerts", "--json", "--after", str(after))
            return json.loads(r.stdout).get("events", [])
        except (subprocess.TimeoutExpired, json.JSONDecodeError, AttributeError):
            return []

    def stop(self) -> None:
        try:
            self.cmd("stop", timeout=10)
        except subprocess.TimeoutExpired:
            pass
        if self.proc:
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def event_time(ev: dict) -> float | None:
    for src in (ev, ev.get("event") if isinstance(ev.get("event"), dict) else {}):
        t = src.get("time")
        if isinstance(t, (int, float)):
            return float(t)
    return None


def sample_command(path: Path, bait: Path, real: bool) -> list[str]:
    if real:
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return [str(path)]
    if path.suffix == ".sh":
        return ["bash", str(path), str(bait)]
    if path.suffix == ".py":
        return [sys.executable, str(path), str(bait)]
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return [str(path), str(bait)]


def guard_run(a, bins: dict, work: Path, set_name: str, entry: dict, path: Path) -> dict:
    real = set_name == "ransom-real"
    bait = Path(a.bait)
    baseline = make_bait(bait, a.files)
    agent = Agent(bins["wg-agent"], work / "agent-home", bait, work / "agent.log")
    res = {"set": set_name, "name": entry["name"], "sha256": entry["sha256"], "detected": False,
           "time_to_detect_s": None, "event_kind": None, "files_total": len(baseline),
           "files_lost": None, "files_recovered": None, "timed_out": False,
           "exit_code": None, "agent_started": False}
    if not agent.start():
        agent.stop()
        res["error"] = "agent did not start"
        return res
    res["agent_started"] = True
    seq = 0
    t0 = time.time()
    proc = subprocess.Popen(sample_command(path, bait, real), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, cwd=str(work / "samples"))
    deadline = time.monotonic() + a.guard_timeout
    while time.monotonic() < deadline:
        for ev in agent.events(seq):
            seq = max(seq, int(ev.get("seq", 0)))
            if ev.get("kind") in DETECT_KINDS and not res["detected"]:
                et = event_time(ev)
                res.update(detected=True, event_kind=ev["kind"],
                           time_to_detect_s=round(max(0.0, (et or time.time()) - t0), 3))
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    time.sleep(2)  # let the last events arrive
    for ev in agent.events(seq):
        if ev.get("kind") in DETECT_KINDS and not res["detected"]:
            et = event_time(ev)
            res.update(detected=True, event_kind=ev["kind"],
                       time_to_detect_s=round(max(0.0, (et or time.time()) - t0), 3))
    if proc.poll() is None:
        res["timed_out"] = True
        proc.kill()
    res["exit_code"] = proc.wait(timeout=10)
    agent.stop()
    lost_n, lost = count_lost(bait, baseline)
    res["files_lost"] = lost_n
    if a.recover_cmd and lost_n:
        out = work / "recovered"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        cmd = a.recover_cmd.replace("{bait}", str(bait)).replace("{out}", str(out))
        try:
            subprocess.run(cmd, shell=True, timeout=a.recover_timeout, capture_output=True)
        except subprocess.TimeoutExpired:
            res["recover_timed_out"] = True
        res["files_recovered"] = count_recovered(bait, out, baseline, lost)
    elif a.recover_cmd:
        res["files_recovered"] = 0
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--iso", help="sample ISO mount point (default: find label WGLAB)")
    ap.add_argument("--results", help="results disk mount point (default: find label WGRESULTS)")
    ap.add_argument("--work", default="/var/tmp/wglab")
    ap.add_argument("--bait", default="/var/tmp/wglab-test/bait", help="test folder for ransom samples")
    ap.add_argument("--files", type=int, default=40, help="number of bait files")
    ap.add_argument("--guard-timeout", type=int, default=60, help="seconds for each ransom sample")
    ap.add_argument("--recover-cmd", help="recovery command; {bait} and {out} are replaced")
    ap.add_argument("--recover-timeout", type=int, default=300)
    ap.add_argument("--no-guard", action="store_true", help="scan only")
    ap.add_argument("--real", action="store_true", help="run the ransom-real set (REAL malware)")
    ap.add_argument("--poweroff", action="store_true", help="power off at the end")
    a = ap.parse_args(argv)

    check_no_network()
    iso = find_mount("WGLAB", a.iso, write=False)
    res_dir = find_mount("WGRESULTS", a.results, write=True)
    manifest = json.loads((iso / "manifest.json").read_text(encoding="utf-8"))
    if a.real and not manifest.get("allow_real"):
        sys.exit("STOP: --real needs an ISO built with --allow-real")
    work = Path(a.work)
    shutil.rmtree(work, ignore_errors=True)
    (work / "bin").mkdir(parents=True)
    (work / "samples").mkdir()
    bins = {}
    for n in ("wg", "wg-agent"):
        src = iso / "bin" / "linux" / n
        if not src.is_file():
            sys.exit(f"STOP: {src} is missing on the ISO")
        bins[n] = work / "bin" / n
        shutil.copyfile(src, bins[n])
        bins[n].chmod(0o755)
    version = subprocess.run([str(bins["wg"]), "--version"], capture_output=True, text=True).stdout.strip()
    home = work / "wg-home"
    home.mkdir()

    out = {"schema": 1, "guest_os": "linux", "wg_version": version,
           "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "real_run": a.real, "scan": [], "guard": [], "errors": []}
    password = manifest.get("archive_password")
    for set_name in SET_ORDER:
        entries = manifest["sets"].get(set_name, [])
        if set_name == "ransom-real" and not a.real:
            if entries:
                log("skip ransom-real (no --real)")
            continue
        for e in entries:
            if set_name == "ransom" and e["name"].lower().endswith((".ps1", ".exe", ".bat", ".cmd")):
                log(f"skip {e['name']} (not for Linux)")
                continue
            log(f"{set_name}/{e['name']}")
            path = extract(e, iso / "samples" / set_name, work / "samples" / set_name, password)
            if path is None:
                out["errors"].append(f"{set_name}/{e['name']}: cannot extract")
                continue
            if sha256_file(path) != e["sha256"]:
                out["errors"].append(f"{set_name}/{e['name']}: hash differs from the manifest")
                continue
            try:
                item, ms, code = run_wg(bins["wg"], home, path)
            except subprocess.TimeoutExpired:
                out["errors"].append(f"{set_name}/{e['name']}: wg scan timed out")
                continue
            out["scan"].append({"set": set_name, "name": e["name"], "sha256": e["sha256"],
                                "verdict": item.get("verdict", "error"), "score": item.get("score", 0),
                                "reasons": item.get("reasons", []), "scan_ms": round(ms, 1),
                                "exit_code": code})
            if set_name.startswith("ransom") and not a.no_guard:
                out["guard"].append(guard_run(a, bins, work, set_name, e, path))
    out["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    tmp = res_dir / "results.json.tmp"
    tmp.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, res_dir / "results.json")
    subprocess.run(["sync"])
    log(f"results written to {res_dir / 'results.json'}")
    if a.poweroff:
        subprocess.run(["systemctl", "poweroff"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
