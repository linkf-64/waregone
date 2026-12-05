import json
import os

import pytest
from _recovery_samples import make_zip

from waregone import cli, ransomware
from waregone.recovery import plan, snapshots
from waregone.recovery.decryptors import recommend


@pytest.fixture(autouse=True)
def no_real_commands(monkeypatch):
    """Tests must never run real btrfs/lvs/vssadmin."""
    monkeypatch.setattr(snapshots, "_run", lambda cmd: (127, "", "not found"))
    monkeypatch.setattr(snapshots, "_proc_mounts", lambda: [])
    monkeypatch.setattr(snapshots, "_platform", lambda: "linux-test")


def _xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _victim(tmp_path, xor=True):
    d = tmp_path / "victim"
    d.mkdir()
    (d / "@Please_Read_Me@.txt").write_text("Wana Decrypt0r")
    key = os.urandom(8)
    for i in range(3):
        raw = make_zip({"a.txt": os.urandom(30) + b"hello" * 100})
        enc = _xor(raw[:64], key) + raw[64:] if xor else os.urandom(len(raw))
        (d / f"doc{i}.docx.wncry").write_bytes(enc)
    return d


def test_plan_with_weak_header_encryption(tmp_path):
    d = _victim(tmp_path)
    rp = plan(d)
    assert rp.family_candidates[0]["family"] == "WannaCry"
    assert rp.breakable is True                      # same keystream on the PK header of all files
    assert len(rp.salvageable) == 3
    assert any(x.name == "WanaKiwi" for x in rp.decryptors)
    text = " ".join(rp.steps)
    assert "Do not pay" in text and "recover break" in text and "recover salvage" in text
    assert "No snapshot" in text or "snapshot" in text
    json.dumps(rp.to_dict())


def test_plan_strong_crypto_is_honest(tmp_path):
    d = tmp_path / "v"
    d.mkdir()
    for i in range(4):
        (d / f"f{i}.pdf.locked").write_bytes(os.urandom(20000))   # fresh random key per file
    rp = plan(d)
    assert rp.breakable is False and rp.salvageable == []
    assert any("unlikely" in s for s in rp.steps)
    assert rp.decryptors and rp.decryptors[-1].url


def test_plan_missing_dir():
    with pytest.raises(FileNotFoundError):
        plan(__import__("pathlib").Path("/definitely/not/here"))


def test_plan_uses_snapshots(tmp_path):
    d = tmp_path / "live"
    d.mkdir()
    (d / "x.bin").write_bytes(os.urandom(5000))
    (tmp_path / ".snapshots" / "1" / "snapshot").mkdir(parents=True)
    rp = plan(d)
    assert [s.id for s in rp.snapshots] == ["snapper:1"]
    assert any("Restore from a snapshot" in s for s in rp.steps)


def test_recommend():
    names = [d.name for d in recommend("WannaCry")]
    assert names[0] == "WanaKiwi" and any("No More Ransom" in n for n in names)
    assert all(d.url.startswith("https://") for d in recommend("ESXiArgs"))
    unknown = recommend("TotallyUnknownFamily")
    assert [d.url for d in unknown][0] == ransomware.NO_MORE_RANSOM
    assert recommend("")                               # never empty


def test_family_db_extended_and_old_api_works(tmp_path):
    names = {f.name for f in ransomware.FAMILIES}
    assert {"Akira", "ESXiArgs", "LockBit", "WannaCry"} <= names
    assert all(isinstance(f.verified, bool) for f in ransomware.FAMILIES)
    assert any(not f.verified for f in ransomware.FAMILIES)
    (tmp_path / "a.docx.akira").write_bytes(b"x")
    (tmp_path / "akira_readme.txt").write_text("hello")
    top = ransomware.identify(tmp_path)["candidates"][0]
    assert top["family"] == "Akira" and top["verified"] is True
    # a normal README must not match any family
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "readme.txt").write_text("hello archive of royal play")
    assert ransomware.identify(clean)["candidates"] == []


# ---- CLI smoke tests ----

def test_cli_plan_and_json(tmp_path, capsys):
    d = _victim(tmp_path)
    assert cli.main(["recover", "plan", str(d)]) == 0
    assert "Steps:" in capsys.readouterr().out
    assert cli.main(["recover", "plan", str(d), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["family_candidates"]
    assert cli.main(["recover", "plan", str(tmp_path / "nope")]) == 2


def test_cli_snapshots_and_restore(tmp_path, capsys):
    s = tmp_path / ".snapshots" / "3" / "snapshot"
    s.mkdir(parents=True)
    (s / "f.txt").write_text("old")
    live = tmp_path / "live"
    live.mkdir()
    assert cli.main(["recover", "snapshots", str(live), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["snapshots"][0]["id"] == "snapper:3"
    out = tmp_path / "out"
    assert cli.main(["recover", "restore", "snapper:3", "f.txt", "--out", str(out), "--path", str(live)]) == 0
    assert (out / "f.txt").read_text() == "old"
    assert cli.main(["recover", "restore", "9", "f.txt", "--out", str(out), "--path", str(live)]) == 2


def test_cli_salvage(tmp_path, capsys):
    d = tmp_path / "in"
    d.mkdir()
    (d / "n.txt.enc").write_bytes(b"hello world line\n" * 400 + os.urandom(7000))
    assert cli.main(["recover", "salvage", str(d), "--out", str(tmp_path / "o")]) == 0
    assert "text_regions" in capsys.readouterr().out
    assert cli.main(["recover", "salvage", str(d), "--out", str(tmp_path / "o2"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["method"] == "text_regions"


def test_cli_break_and_decrypt(tmp_path, capsys):
    import random
    rng = random.Random(5)
    orig = b"%PDF-1.4 " + bytes(rng.choice(b"abcdefg hij\n") for _ in range(800))
    key = b"k3y!"
    d = tmp_path / "enc"
    d.mkdir()
    (tmp_path / "orig.pdf").write_bytes(orig)
    (tmp_path / "orig.pdf.locked").write_bytes(_xor(orig, key))
    (d / "b.pdf.locked").write_bytes(_xor(orig[::-1][:-9] + b"%PDF-1.4 "[::1], key))
    (d / "c.pdf.locked").write_bytes(_xor(b"%PDF-1.7 other", key))
    rc = cli.main(["recover", "break", str(tmp_path / "orig.pdf"), str(tmp_path / "orig.pdf.locked"),
                   "--decrypt-dir", str(d), "--ext", ".locked", "--out", str(tmp_path / "o")])
    out = capsys.readouterr().out
    assert rc == 0 and "xor_repeating" in out
    assert (tmp_path / "o" / "c.pdf").read_bytes() == b"%PDF-1.7 other"
    # random data: honest failure, exit 2
    (tmp_path / "r.bin").write_bytes(os.urandom(2000))
    rc = cli.main(["recover", "break", str(tmp_path / "orig.pdf"), str(tmp_path / "r.bin")])
    assert rc == 2 and "cannot be broken" in capsys.readouterr().out


def test_cli_carve(tmp_path, capsys):
    from _recovery_samples import make_png
    img = tmp_path / "d.img"
    img.write_bytes(os.urandom(1024) + make_png() + os.urandom(2000))
    assert cli.main(["recover", "carve", str(img), "--out", str(tmp_path / "o"), "--types", "png", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["files"][0]["type"] == "png"
    assert cli.main(["recover", "carve", str(tmp_path / "missing"), "--out", str(tmp_path / "o")]) == 2


def test_old_commands_still_work(tmp_path, capsys):
    (tmp_path / "a.jpg.wncry").write_bytes(os.urandom(50))
    assert cli.main(["ransom-id", str(tmp_path)]) == 0
    assert "WannaCry" in capsys.readouterr().out
    assert cli.main(["xor-recover", str(tmp_path / "a.jpg.wncry"), str(tmp_path / "a.jpg.wncry")]) in (0, 2)
