"""The Rust and Python quarantine use the same vault format."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from waregone import rust_engine
from waregone.quarantine import KEY, Quarantine
from waregone.scanner import EICAR

WG = rust_engine.find_rust_binary("wg")
pytestmark = pytest.mark.skipif(WG is None, reason="Rust wg binary not built")


def wg(*args, home: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ, WAREGONE_HOME=str(home))
    return subprocess.run([str(WG), *map(str, args)], capture_output=True, text=True, env=env, timeout=60)


def test_wg_scan_quarantine_then_python_restores(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "eicar.com").write_bytes(EICAR)
    (data / "ok.txt").write_text("fine")
    vault = tmp_path / "vault"
    r = wg("scan", data, "--quarantine", "--vault", vault, "--json", "--no-user-signatures", home=tmp_path)
    assert r.returncode == 1, r.stderr
    out = json.loads(r.stdout)
    qid = out[0]["quarantine_id"]
    assert not (data / "eicar.com").exists() and (data / "ok.txt").exists()
    assert (vault / f"{qid}.bin").read_bytes() == bytes(b ^ KEY for b in EICAR)
    q = Quarantine(vault)
    [meta] = list(q.list())
    assert meta["id"] == qid and meta["original_path"] == str((data / "eicar.com").resolve())
    assert meta["sha256"] == out[0]["sha256"] and meta["reasons"] == out[0]["reasons"]
    assert q.restore(qid).read_bytes() == EICAR


def test_text_output_and_python_items_in_wg(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "eicar.com").write_bytes(EICAR)
    vault = tmp_path / "vault"
    r = wg("scan", data, "--quarantine", "--vault", vault, "--no-user-signatures", home=tmp_path)
    assert "-> quarantined as " in r.stdout
    # Python adds an item; wg lists, restores and deletes Python and Rust items.
    other = tmp_path / "other.bin"
    other.write_bytes(b"python item")
    pid = Quarantine(vault).add(other, ["test"], "")
    listing = wg("quarantine", "list", "--vault", vault, home=tmp_path).stdout
    assert pid in listing and "eicar.com" in listing and len(listing.splitlines()) == 2
    r = wg("quarantine", "restore", pid, "--vault", vault, home=tmp_path)
    assert r.returncode == 0 and other.read_bytes() == b"python item"
    r = wg("quarantine", "restore", pid, "--vault", vault, home=tmp_path)
    assert r.returncode == 2 and "no quarantined item" in r.stderr
    rid = listing.split()[0] if listing.split()[0] != pid else listing.splitlines()[1].split()[0]
    assert wg("quarantine", "delete", rid, "--vault", vault, home=tmp_path).returncode == 0
    assert list(Quarantine(vault).list()) == []
    assert wg("quarantine", "delete", "../../x", "--vault", vault, home=tmp_path).returncode == 2


def test_restore_never_overwrites(tmp_path):
    f = tmp_path / "a.exe"
    f.write_bytes(b"x")
    vault = tmp_path / "vault"
    qid = Quarantine(vault).add(f, [], "")
    f.write_bytes(b"new file")
    r = wg("quarantine", "restore", qid, "--vault", vault, home=tmp_path)
    assert r.returncode == 2 and f.read_bytes() == b"new file"
    r = wg("quarantine", "restore", qid, "--dest", tmp_path / "sub" / "b.exe", "--vault", vault, home=tmp_path)
    assert r.returncode == 0 and (tmp_path / "sub" / "b.exe").read_bytes() == b"x"
