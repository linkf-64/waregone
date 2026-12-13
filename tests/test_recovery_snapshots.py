import json
import os
from pathlib import Path

import pytest

from waregone.recovery import snapshots as sn

VSSADMIN = """vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool

Contents of shadow copy set ID: {11111111-aaaa-bbbb-cccc-000000000001}
   Contained 1 shadow copies at creation time: 5/6/2024 3:04:05 PM
      Shadow Copy ID: {22222222-aaaa-bbbb-cccc-000000000002}
         Original Volume: (C:)\\\\?\\Volume{abc}\\
         Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3
         Originating Machine: PC
Contents of shadow copy set ID: {11111111-aaaa-bbbb-cccc-000000000009}
   Contained 1 shadow copies at creation time: 5/7/2024 1:00:00 AM
      Shadow Copy ID: {22222222-aaaa-bbbb-cccc-000000000008}
         Original Volume: (D:)\\\\?\\Volume{def}\\
         Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy4
"""

CIM = json.dumps([{"ID": "{AAA}", "InstallDate": "2024-05-06T15:04:05", "DeviceObject":
                   "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy7", "VolumeName": "\\\\?\\Volume{x}\\"}])

BTRFS = """ID 257 gen 20 cgen 19 top level 5 otime 2024-01-02 03:04:05 path .snapshots/1/snapshot
ID 258 gen 30 cgen 29 top level 5 otime 2024-02-03 04:05:06 path .snapshots/2/snapshot
"""

LVS = json.dumps({"report": [{"lv": [
    {"lv_name": "root", "vg_name": "vg0", "lv_attr": "owi-aos---", "origin": "", "lv_time": "", "lv_path": "/dev/vg0/root"},
    {"lv_name": "snap1", "vg_name": "vg0", "lv_attr": "swi-a-s---", "origin": "root",
     "lv_time": "2024-03-04 05:06:07 +0000", "lv_path": "/dev/vg0/snap1"}]}]})


@pytest.fixture
def fake_run(monkeypatch):
    """Mock subprocess: map tool name -> (rc, stdout). Records every command."""
    table: dict = {}
    calls: list = []

    def run(cmd):
        calls.append(cmd)
        return table.get(cmd[0], (127, "", f"{cmd[0]}: not found")) + (("",) if len(table.get(cmd[0], ())) == 2 else ())

    monkeypatch.setattr(sn, "_run", run)
    monkeypatch.setattr(sn, "_proc_mounts", lambda: [])
    run.table, run.calls = table, calls
    return run


def test_parse_vssadmin_and_cim():
    rows = sn.parse_vssadmin(VSSADMIN)
    assert [r["volume"] for r in rows] == ["C:", "D:"]
    assert rows[0]["device"].endswith("HarddiskVolumeShadowCopy3") and rows[0]["created"].startswith("5/6/2024")
    assert sn.parse_cim_json(CIM)[0]["device"].endswith("ShadowCopy7")
    assert sn.parse_cim_json("not json") == []


def test_vss_listing_filters_drive_and_uses_globalroot(monkeypatch, fake_run):
    monkeypatch.setattr(sn, "_platform", lambda: "win32")
    fake_run.table["powershell"] = (1, "")
    fake_run.table["vssadmin"] = (0, VSSADMIN)
    from pathlib import PureWindowsPath

    monkeypatch.setattr(sn, "Path", lambda p: PureWindowsPath(p))
    snaps = sn.list_snapshots(PureWindowsPath("C:/Users/me"))
    assert len(snaps) == 1 and snaps[0].source == "vss" and snaps[0].id.startswith("vss:{2222")
    assert snaps[0].root == "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\"


def test_vss_needs_admin_gives_note_not_crash(monkeypatch, fake_run):
    monkeypatch.setattr(sn, "_platform", lambda: "win32")
    fake_run.table["powershell"] = (1, "")
    fake_run.table["vssadmin"] = (1, "")
    snaps, notes = sn.list_snapshots_with_notes(os.path.abspath("."))  # type: ignore[arg-type]
    assert snaps == [] and any("vss" in n for n in notes)


def test_cim_json_used_first(monkeypatch, fake_run):
    monkeypatch.setattr(sn, "_platform", lambda: "win32")
    fake_run.table["powershell"] = (0, CIM)
    snaps = sn.list_snapshots(__import__("pathlib").Path("/x"))
    assert [s.id for s in snaps] == ["vss:{AAA}"]
    assert all(c[0] != "vssadmin" for c in fake_run.calls)


def test_btrfs(monkeypatch, fake_run, tmp_path):
    monkeypatch.setattr(sn, "_platform", lambda: "linux")
    fake_run.table["btrfs"] = (0, BTRFS)
    monkeypatch.setattr(sn, "_mount_point", lambda p: tmp_path)
    (tmp_path / ".snapshots/1/snapshot").mkdir(parents=True)
    snaps, notes = sn.list_snapshots_with_notes(tmp_path)
    b = [s for s in snaps if s.source == "btrfs"]
    assert [s.id for s in b] == ["btrfs:257", "btrfs:258"]
    assert b[0].created == "2024-01-02T03:04:05" and b[0].root == str(tmp_path / ".snapshots/1/snapshot")
    assert any("258" in n and "not mounted" in n for n in notes)
    assert all(c[:3] == ["btrfs", "subvolume", "list"] for c in fake_run.calls if c[0] == "btrfs")


def test_snapper_and_restore(monkeypatch, fake_run, tmp_path):
    monkeypatch.setattr(sn, "_platform", lambda: "linux")
    for n, d in (("1", "2024-01-01 10:00:00"), ("2", "2024-01-02 10:00:00")):
        s = tmp_path / ".snapshots" / n
        (s / "snapshot" / "docs").mkdir(parents=True)
        (s / "info.xml").write_text(f"<snapshot><num>{n}</num><date>{d}</date>"
                                    f"<description>daily {n}</description></snapshot>")
        (s / "snapshot" / "docs" / "a.txt").write_text(f"version {n}")
    (tmp_path / "live").mkdir()
    snaps = [s for s in sn.list_snapshots(tmp_path / "live") if s.source == "snapper"]
    assert [s.id for s in snaps] == ["snapper:1", "snapper:2"]
    assert snaps[0].created == "2024-01-01T10:00:00" and snaps[1].description == "daily 2"
    out = tmp_path / "restored"
    files = sn.restore_from_snapshot(snaps[0], __import__("pathlib").Path("docs"), out)
    assert [f.read_text() for f in files] == ["version 1"] and files[0] == out / "docs" / "a.txt"
    # a second restore never overwrites
    files2 = sn.restore_from_snapshot(snaps[1], __import__("pathlib").Path("docs/a.txt"), out)
    assert files2[0].name == "a.txt.1" and (out / "docs" / "a.txt").read_text() == "version 1"
    # the snapshot is untouched
    assert (tmp_path / ".snapshots/1/snapshot/docs/a.txt").read_text() == "version 1"


def test_restore_rejects_bad_paths(tmp_path):
    from pathlib import Path
    (tmp_path / "root").mkdir()
    snap = sn.Snapshot("snapper:1", "snapper", "", str(tmp_path / "root"))
    for bad in ("../x", "/etc/passwd"):
        with pytest.raises(ValueError):
            sn.restore_from_snapshot(snap, Path(bad), tmp_path / "o")
    with pytest.raises(FileNotFoundError):
        sn.restore_from_snapshot(snap, Path("nope.txt"), tmp_path / "o")
    with pytest.raises(ValueError):                 # output inside the snapshot
        (tmp_path / "root" / "f").write_text("x")
        sn.restore_from_snapshot(snap, Path("f"), tmp_path / "root" / "out")


def test_timeshift_rsync_layout(monkeypatch, fake_run, tmp_path):
    monkeypatch.setattr(sn, "_platform", lambda: "win32x")   # skip the real /timeshift paths
    base = tmp_path / "timeshift" / "snapshots" / "2024-03-05_10-20-30" / "localhost" / "home"
    base.mkdir(parents=True)
    (base / "f.txt").write_text("old")
    snaps = sn._list_timeshift(tmp_path, [])
    assert len(snaps) == 1 and snaps[0].created == "2024-03-05T10:20:30"
    assert Path(snaps[0].root).parts[-2:] == ("2024-03-05_10-20-30", "localhost")
    out = sn.restore_from_snapshot(snaps[0], __import__("pathlib").Path("home/f.txt"), tmp_path / "o")
    assert out[0].read_text() == "old"


def test_zfs_snapshot_dir(monkeypatch, fake_run, tmp_path):
    monkeypatch.setattr(sn, "_platform", lambda: "freebsd")
    (tmp_path / ".zfs" / "snapshot" / "auto-2024-01-01").mkdir(parents=True)
    (tmp_path / ".zfs" / "snapshot" / "auto-2024-01-01" / "x").write_text("z")
    (tmp_path / "data").mkdir()
    snaps = [s for s in sn.list_snapshots(tmp_path / "data") if s.source == "zfs"]
    assert [s.id for s in snaps] == ["zfs:auto-2024-01-01"]


def test_lvm(monkeypatch, fake_run, tmp_path):
    monkeypatch.setattr(sn, "_platform", lambda: "linux")
    fake_run.table["lvs"] = (0, LVS)
    snaps, notes = sn.list_snapshots_with_notes(tmp_path)
    lv = [s for s in snaps if s.source == "lvm"]
    assert [s.id for s in lv] == ["lvm:vg0/snap1"] and lv[0].root == "/dev/vg0/snap1"
    assert any("mount -o ro" in n for n in notes)
    with pytest.raises(sn.SnapshotError):            # not mounted: Waregone does not mount
        sn.restore_from_snapshot(lv[0], __import__("pathlib").Path("a"), tmp_path / "o")
    # mounted snapshot: the mount point becomes the root
    monkeypatch.setattr(sn, "_proc_mounts", lambda: [("/dev/vg0/snap1", str(tmp_path))])
    lv = [s for s in sn.list_snapshots(tmp_path) if s.source == "lvm"]
    assert lv[0].root == str(tmp_path)


def test_missing_tools_give_empty_list_and_note(monkeypatch, fake_run, tmp_path):
    monkeypatch.setattr(sn, "_platform", lambda: "linux")
    snaps, notes = sn.list_snapshots_with_notes(tmp_path)
    assert snaps == [] and any("No snapshots found" in n for n in notes)


def test_run_wrapper_never_raises(monkeypatch):
    import subprocess

    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(subprocess, "run", boom)
    assert sn._run(["btrfs", "x"])[0] == 126


def test_find_snapshot(monkeypatch, fake_run, tmp_path):
    monkeypatch.setattr(sn, "_platform", lambda: "linux")
    (tmp_path / ".snapshots/5/snapshot").mkdir(parents=True)
    assert sn.find_snapshot("5", tmp_path).id == "snapper:5"
    assert sn.find_snapshot("snapper:5", tmp_path).id == "snapper:5"
    with pytest.raises(sn.SnapshotError):
        sn.find_snapshot("9", tmp_path)
