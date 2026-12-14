"""Tests for the evaluation lab scripts (lab/). They need no libvirt and no VM."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LAB = Path(__file__).resolve().parent.parent / "lab"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, LAB / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


iso = _load("lab_check_isolation", "host/check_isolation.py")
report = _load("lab_report", "host/report.py")
stage = _load("lab_stage", "host/stage_samples.py")
benign = _load("lab_benign", "host/make_benign_set.py")


def _template(installer: str = "") -> str:
    t = (LAB / "host" / "vm.xml.template").read_text()
    for k, v in {"@NAME@": "t", "@SYSTEM_IMG@": "/x/s.qcow2", "@RESULTS_IMG@": "/x/r.img",
                 "@SAMPLES_ISO@": "/x/s.iso", "@MEM_MIB@": "1024", "@VCPUS@": "1",
                 "@INSTALLER_DISK@": installer}.items():
        t = t.replace(k, v)
    return t


def _with(xml: str, extra: str) -> str:
    return xml.replace("</devices>", extra + "\n</devices>")


# ---- isolation checker ----

def test_template_passes():
    assert iso.check_xml(_template()) == []


def test_template_with_installer_passes():
    inst = ("<disk type='file' device='cdrom'><driver name='qemu' type='raw'/>"
            "<source file='/x/os.iso'/><target dev='sdd' bus='sata'/><readonly/></disk>")
    assert iso.check_xml(_template(inst)) == []


@pytest.mark.parametrize("extra,word", [
    ("<interface type='network'><source network='default'/></interface>", "interface"),
    ("<interface type='user'/>", "interface"),
    ("<filesystem type='mount'><source dir='/h'/><target dir='x'/></filesystem>", "filesystem"),
    ("<channel type='spicevmc'><target type='virtio' name='com.redhat.spice.0'/></channel>", "channel"),
    ("<hostdev mode='subsystem' type='usb'/>", "hostdev"),
    ("<redirdev bus='usb' type='spicevmc'/>", "redirdev"),
    ("<vsock model='virtio'><cid auto='yes'/></vsock>", "vsock"),
    ("<sound model='ich9'/>", "sound"),
])
def test_forbidden_devices_fail(extra, word):
    problems = iso.check_xml(_with(_template(), extra))
    assert any(word in p for p in problems), problems


def test_spice_needs_clipboard_off():
    xml = _template().replace("type='vnc'", "type='spice'")
    problems = iso.check_xml(xml)
    assert any("clipboard" in p for p in problems)
    assert any("file transfer" in p for p in problems)
    fixed = xml.replace("</graphics>", "<clipboard copypaste='no'/><filetransfer enable='no'/></graphics>")
    assert iso.check_xml(fixed) == []


def test_vnc_on_all_interfaces_fails():
    xml = _template().replace("127.0.0.1", "0.0.0.0")
    assert any("localhost" in p for p in iso.check_xml(xml))


def test_writable_extra_disk_fails():
    extra = "<disk type='file' device='disk'><source file='/x/o.img'/><target dev='sde' bus='sata'/></disk>"
    assert any("writable" in p for p in iso.check_xml(_with(_template(), extra)))


def test_readonly_results_disk_fails():
    xml = _template().replace("<target dev='sdb' bus='sata'/>", "<target dev='sdb' bus='sata'/><readonly/>")
    assert any("results disk" in p for p in iso.check_xml(xml))


def test_network_disk_fails():
    extra = "<disk type='network' device='disk'><source protocol='nbd' name='x'/><target dev='sdf'/><readonly/></disk>"
    assert any("network" in p for p in iso.check_xml(_with(_template(), extra)))


def test_qemu_commandline_fails():
    xml = _template().replace("<domain type='kvm'>", "<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>")
    xml = xml.replace("</domain>", "<qemu:commandline><qemu:arg value='-nic'/></qemu:commandline></domain>")
    assert any("qemu:commandline" in p for p in iso.check_xml(xml))


def test_bad_xml_fails():
    assert iso.check_xml("<not xml") != []
    assert iso.check_xml("<other/>") != []


def test_snapshot_check():
    assert iso.check_snapshots(["clean", "x"], "clean") == []
    assert iso.check_snapshots([], "clean") != []


def _cli(tmp_path, xml, snaps):
    f = tmp_path / "vm.xml"
    f.write_text(xml)
    return subprocess.run([sys.executable, "-I", str(LAB / "host" / "check_isolation.py"),
                           "--xml", str(f), "--snapshots", snaps], capture_output=True, text=True)


def test_cli_exit_codes(tmp_path):
    ok = _cli(tmp_path, _template(), "clean")
    assert ok.returncode == 0
    no_snap = _cli(tmp_path, _template(), "")
    assert no_snap.returncode == 1 and "ISOLATION CHECK FAILED" in no_snap.stderr
    nic = _cli(tmp_path, _with(_template(), "<interface type='user'/>"), "clean")
    assert nic.returncode == 1 and "interface" in nic.stderr


# ---- staging ----

def test_stage_benign_set(tmp_path):
    src, out = tmp_path / "samples", tmp_path / "stage"
    assert benign.main(["--out", str(src)]) == 0
    assert stage.main(["--samples", str(src), "--out", str(out)]) == 0
    m = json.loads((out / "manifest.json").read_text())
    assert {e["name"] for e in m["sets"]["malware"]} == {"eicar.com.txt", "eicar-crlf.com.txt"}
    assert not m["sets"]["ransom-real"]
    for s, entries in m["sets"].items():
        for e in entries:
            data = (out / "samples" / s / e["file"]).read_bytes()
            assert hashlib.sha256(data).hexdigest() == e["sha256"]
    assert "eicar.com.txt" in (out / "MANIFEST.sha256").read_text()


def test_stage_refuses_real_without_flag(tmp_path):
    src = tmp_path / "s"
    (src / "ransom-real").mkdir(parents=True)
    (src / "ransom-real" / "x.bin").write_bytes(b"opaque")
    with pytest.raises(SystemExit):
        stage.stage(src, tmp_path / "o", False, False)
    assert stage.stage(src, tmp_path / "o2", False, True)["sets"]["ransom-real"]


def test_stage_refuses_links_and_bad_names(tmp_path):
    src = tmp_path / "s"
    (src / "malware").mkdir(parents=True)
    (src / "malware" / "bad name;rm.bin").write_bytes(b"x")
    with pytest.raises(SystemExit):
        stage.stage(src, tmp_path / "o", False, False)
    (src / "malware" / "bad name;rm.bin").unlink()
    (src / "malware" / "link").symlink_to("/etc/passwd")
    with pytest.raises(SystemExit):
        stage.stage(src, tmp_path / "o2", False, False)


def test_stage_needs_empty_out(tmp_path):
    (tmp_path / "o").mkdir()
    (tmp_path / "o" / "f").write_text("x")
    with pytest.raises(SystemExit):
        stage.stage(tmp_path, tmp_path / "o", False, False)


# ---- report ----

RESULTS = {
    "schema": 1, "guest_os": "linux", "wg_version": "wg 0.7.0", "started": "t0", "finished": "t1",
    "real_run": False,
    "scan": [
        {"set": "malware", "name": "a.bin", "sha256": "a" * 64, "verdict": "malicious", "score": 100, "scan_ms": 5},
        {"set": "malware", "name": "b.bin", "sha256": "b" * 64, "verdict": "suspicious", "score": 50, "scan_ms": 5},
        {"set": "malware", "name": "c|x.bin", "sha256": "c" * 64, "verdict": "clean", "score": 0, "scan_ms": 5},
        {"set": "malware", "name": "d.bin", "sha256": "d" * 64, "verdict": "malicious", "score": 90, "scan_ms": 5},
        {"set": "clean", "name": "ok1", "sha256": "1" * 64, "verdict": "clean", "score": 0, "scan_ms": 1},
        {"set": "clean", "name": "ok2", "sha256": "2" * 64, "verdict": "clean", "score": 0, "scan_ms": 1},
        {"set": "clean", "name": "ok3", "sha256": "3" * 64, "verdict": "suspicious", "score": 50, "scan_ms": 1,
         "reasons": ["packed"]},
        {"set": "clean", "name": "ok4", "sha256": "4" * 64, "verdict": "clean", "score": 0, "scan_ms": 1},
        {"set": "ransom", "name": "fake.sh", "sha256": "f" * 64, "verdict": "clean", "score": 0, "scan_ms": 1},
    ],
    "guard": [
        {"set": "ransom", "name": "fake.sh", "detected": True, "time_to_detect_s": 1.5, "event_kind": "canary_touched",
         "files_total": 40, "files_lost": 4, "files_recovered": 3, "timed_out": False},
        {"set": "ransom", "name": "slow.sh", "detected": False, "time_to_detect_s": None, "event_kind": None,
         "files_total": 40, "files_lost": 40, "files_recovered": 0, "timed_out": True},
    ],
    "errors": ["x <script>"],
}


def test_report_numbers():
    text = report.render(RESULTS)
    assert "75.0% (3/4)" in text          # detection, malware set
    assert "50.0% (1/2)" in text          # guard detection
    assert "25.0% (1/4)" in text          # false positives
    assert "6.8% (3/44)" in text          # recovery: 3 of 44 lost files
    assert "55.0% (44/80)" in text        # files lost
    assert "MISSED: c\\|x.bin" in text    # pipe escaped
    assert "FALSE POSITIVE: ok3" in text
    assert "<script>" not in text


def test_report_without_recovery_or_samples():
    data = dict(RESULTS, scan=[], guard=[{"detected": True, "files_total": 10, "files_lost": 2,
                                         "files_recovered": None, "time_to_detect_s": 2}])
    text = report.render(data)
    assert "n/a (no samples)" in text
    assert "n/a (no recovery command was used)" in text


def test_report_rejects_bad_files(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"schema": 2}))
    with pytest.raises(SystemExit):
        report.load(p)
    p.write_text("not json")
    assert report.main([str(p)]) == 2


def test_report_cli_with_bom(tmp_path):
    p = tmp_path / "r.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps(RESULTS).encode())
    out = tmp_path / "r.md"
    r = subprocess.run([sys.executable, "-I", str(LAB / "host" / "report.py"), str(p), "-o", str(out)])
    assert r.returncode == 0 and "Detection rate" in out.read_text()


# ---- fake ransomware (our own harmless script, test folder only) ----

@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="needs bash")
def test_fake_ransom_sh_marker_and_scope(tmp_path):
    script = LAB / "guest" / "fake-ransom.sh"
    bait = tmp_path / "bait"
    bait.mkdir()
    (bait / "a.txt").write_text("hello")
    other = tmp_path / "other.txt"
    other.write_text("keep")
    r = subprocess.run(["bash", str(script), str(bait), "1"], capture_output=True)
    assert r.returncode == 2 and (bait / "a.txt").read_text() == "hello"   # no marker: refuse
    (bait / ".wg-lab-testfolder").write_text("m")
    r = subprocess.run(["bash", str(script), str(bait), "1"], capture_output=True)
    assert r.returncode == 0
    assert not (bait / "a.txt").exists() and (bait / "a.txt.locked").exists()
    assert other.read_text() == "keep"
    assert (bait / "README_FAKE_RANSOM.txt").exists()
