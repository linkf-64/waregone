"""ClamAV and VirusTotal engines (subprocess, socket and network are mocked or local)."""
import json
import os
import socket
import sys
import struct
import subprocess
import threading
import urllib.error

import pytest

from test_detect_samples import home  # noqa: F401

from waregone.cli import main
from waregone.detect import clamav as clam_mod
from waregone.detect import virustotal as vt_mod
from waregone.detect.clamav import ClamAV, parse_output
from waregone.detect.virustotal import VirusTotal
from waregone.scanner import Scanner


def sample(tmp_path, name="s.bin", data=b"\x01\x02clean data" * 10):
    p = tmp_path / name
    p.write_bytes(data)
    return p


# --- ClamAV ------------------------------------------------------------------------------

def test_parse_output():
    out = "/tmp/a: Win.Test.EICAR_HDB-1 FOUND\n/tmp/b: OK\n/tmp/c: Access denied. ERROR\n"
    assert parse_output(out) == (["Win.Test.EICAR_HDB-1"], ["/tmp/c: Access denied. ERROR"])


def test_clamdscan_found(home, tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, stdout=f"{cmd[-1]}: Eicar-Signature FOUND\n", stderr="")
    monkeypatch.setattr(clam_mod.subprocess, "run", fake_run)
    eng = ClamAV("clamdscan", "/usr/bin/clamdscan")
    f = Scanner(clamav=eng).scan_file(sample(tmp_path))
    assert f.engine_hits["clamav"] == ["Eicar-Signature"]
    assert f.verdict == "malicious" and ("--fdpass" in calls[0]) == (sys.platform != "win32")


def test_clamscan_clean_and_error(home, tmp_path, monkeypatch):
    monkeypatch.setattr(clam_mod.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="x: OK\n", stderr=""))
    assert Scanner(clamav=ClamAV("clamscan", "/usr/bin/clamscan")).scan_file(sample(tmp_path)).verdict == "clean"
    monkeypatch.setattr(clam_mod.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, stdout="", stderr="no database"))
    f = Scanner(clamav=ClamAV("clamscan", "/usr/bin/clamscan")).scan_file(sample(tmp_path))
    assert f.verdict == "clean" and "no database" in f.details["clamav_error"]


def test_clamav_detect_order(monkeypatch):
    monkeypatch.setattr(clam_mod, "SOCKET_CANDIDATES", ())
    monkeypatch.delenv("CLAMD_SOCKET", raising=False)
    monkeypatch.setattr(clam_mod.shutil, "which", lambda n: {"clamscan": "/x/clamscan"}.get(n))
    assert ClamAV.detect() is None                         # auto: no slow clamscan
    assert ClamAV.detect(allow_clamscan=True).method == "clamscan"
    monkeypatch.setattr(clam_mod.shutil, "which", lambda n: "/x/" + n)
    assert ClamAV.detect().method == "clamdscan"


def test_clamav_requested_but_missing_warns(home, monkeypatch):
    monkeypatch.setattr(clam_mod, "SOCKET_CANDIDATES", ())
    monkeypatch.setattr(clam_mod.shutil, "which", lambda n: None)
    s = Scanner(clamav=True)
    assert s.clam is None and "ClamAV requested" in s.warnings[0]


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform == "win32", reason="Unix sockets only")
def test_clamd_socket_instream(home, tmp_path):
    sock_path = str(tmp_path / "clamd.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(2)
    got = {}

    def serve():
        for _ in range(2):
            c, _ = srv.accept()
            cmd = b""
            while not cmd.endswith(b"\0"):
                cmd += c.recv(1)
            if cmd == b"zPING\0":
                c.sendall(b"PONG\0")
            else:
                data = b""
                while True:
                    n = struct.unpack(">I", c.recv(4, socket.MSG_WAITALL))[0]
                    if n == 0:
                        break
                    data += c.recv(n, socket.MSG_WAITALL)
                got["data"] = data
                c.sendall(b"stream: Fake.Sig FOUND\0")
            c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    os.environ["CLAMD_SOCKET"] = sock_path
    try:
        eng = ClamAV.detect()
        assert eng is not None and eng.method == "socket"
        f = Scanner(clamav=eng).scan_file(sample(tmp_path, data=b"payload123"))
    finally:
        del os.environ["CLAMD_SOCKET"]
        srv.close()
    t.join(5)
    assert got["data"] == b"payload123" and f.engine_hits["clamav"] == ["Fake.Sig"]


# --- VirusTotal --------------------------------------------------------------------------

class FakeClock:
    def __init__(self):
        self.t = 1000.0
        self.slept = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


def make_vt(tmp_path, responses, per_minute=4):
    clock = FakeClock()
    vt = VirusTotal("KEY", cache_path=tmp_path / "vt.json", per_minute=per_minute,
                    clock=clock.now, sleep=clock.sleep)
    calls = []

    def fetch(sha):
        calls.append(sha)
        r = responses[len(calls) - 1] if len(calls) <= len(responses) else None
        if isinstance(r, Exception):
            raise r
        return r
    vt._fetch = fetch
    return vt, calls, clock


def vt_doc(mal, total=70):
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": mal, "suspicious": 0,
                                                            "undetected": total - mal}}}}


def test_vt_requires_key(monkeypatch, home):
    monkeypatch.delenv("WAREGONE_VT_API_KEY", raising=False)
    s = Scanner(vt=True, clamav=False)
    assert s.vt is None and "VirusTotal lookup is off" in s.warnings[0]


def test_vt_only_sends_sha256_in_url(monkeypatch, tmp_path):
    seen = {}

    class R:
        def read(self): return json.dumps(vt_doc(1)).encode()
        def __enter__(self): return self
        def __exit__(self, *a): pass

    def fake_urlopen(req, timeout=0):
        seen["url"], seen["data"], seen["headers"] = req.full_url, req.data, dict(req.header_items())
        return R()
    monkeypatch.setattr(vt_mod.urllib.request, "urlopen", fake_urlopen)
    vt = VirusTotal("KEY", cache_path=tmp_path / "c.json", per_minute=1000)
    vt.lookup("A" * 64)
    assert seen["url"] == vt_mod.API_URL + "a" * 64
    assert seen["data"] is None                       # GET without a body: no file content
    assert seen["headers"]["X-apikey"] == "KEY"


def test_vt_rate_limit_and_cache(tmp_path):
    vt, calls, clock = make_vt(tmp_path, [vt_doc(5), vt_doc(0), vt_doc(2)], per_minute=4)
    a, b, c = "a" * 64, "b" * 64, "c" * 64
    assert vt.lookup(a)["malicious"] == 5
    assert vt.lookup(a)["malicious"] == 5       # cache hit, no call
    vt.lookup(b)
    vt.lookup(c)
    assert calls == [a, b, c]
    assert len(clock.slept) == 2 and all(abs(s - 15.0) < 0.01 for s in clock.slept)
    # a new instance reads the cache file
    vt2, calls2, _ = make_vt(tmp_path, [])
    assert vt2.lookup(b) is not None and calls2 == []


def test_vt_unknown_hash_and_errors(tmp_path):
    vt, calls, _ = make_vt(tmp_path, [None])
    assert vt.lookup("d" * 64) is None
    assert vt.lookup("d" * 64) is None and len(calls) == 1      # unknown is cached too
    vt2, calls2, _ = make_vt(tmp_path / "x", [vt_mod.VTError("quota")])
    assert vt2.lookup("e" * 64) is None and vt2.disabled_reason == "quota"
    assert vt2.lookup("f" * 64) is None and len(calls2) == 1    # no more calls after an error


def test_vt_http_errors(monkeypatch, tmp_path):
    def boom(code):
        def f(req, timeout=0):
            raise urllib.error.HTTPError(req.full_url, code, "x", {}, None)
        return f
    vt = VirusTotal("KEY", cache_path=tmp_path / "c.json", per_minute=1000)
    monkeypatch.setattr(vt_mod.urllib.request, "urlopen", boom(404))
    assert vt._fetch("a" * 64) is None
    monkeypatch.setattr(vt_mod.urllib.request, "urlopen", boom(429))
    with pytest.raises(vt_mod.VTError, match="rate limit"):
        vt._fetch("a" * 64)
    monkeypatch.setattr(vt_mod.urllib.request, "urlopen", boom(401))
    with pytest.raises(vt_mod.VTError, match="API key"):
        vt._fetch("a" * 64)


def test_scanner_vt_adds_score_only_for_suspicious_files(home, tmp_path):
    bad = tmp_path / "x.bat"
    bad.write_text("powershell -enc AAAA \n")          # score 30: suspicious
    ok = tmp_path / "ok.txt"
    ok.write_text("hello")
    vt, calls, _ = make_vt(tmp_path, [vt_doc(9)])
    s = Scanner(clamav=False, vt=vt)
    f = s.scan_file(bad)
    assert f.verdict == "malicious" and f.engine_hits["virustotal"] == ["9/70"]
    s.scan_file(ok)
    assert len(calls) == 1                              # clean file: no lookup


def test_cli_vt_flag_without_key_prints_note(home, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("WAREGONE_VT_API_KEY", raising=False)
    (tmp_path / "a.txt").write_text("x")
    main(["--vault", str(tmp_path / "v"), "scan", str(tmp_path / "a.txt"), "--vt", "--no-clamav"])
    assert "VirusTotal lookup is off" in capsys.readouterr().err
