import json
import random
import sqlite3
import zipfile

import pytest
from _recovery_samples import make_jpeg, make_png, make_sqlite, make_zip

from waregone.recovery import salvage
from waregone.recovery.salvage import salvage_file, salvage_path

_RND = random.Random()


def urandom(n: int) -> bytes:
    """Random bytes from a seed per test, so the results do not change between runs."""
    return _RND.randbytes(n)


@pytest.fixture(autouse=True)
def _seed(request):
    _RND.seed(request.node.name)
    random.seed(request.node.name)


def _rnd_text(n, seed=7):
    r = random.Random(seed)
    words = "alpha beta gamma delta invoice customer total payment report quarter".split()
    out = []
    while sum(len(w) + 1 for w in out) < n:
        out.append(r.choice(words))
        if r.random() < 0.1:
            out.append("\n")
    return " ".join(out).encode()[:n]


def _clobber(data: bytes, start: int, end: int) -> bytes:
    return data[:start] + urandom(end - start) + data[end:]


def test_zip_members_survive_head_encryption(tmp_path):
    files = {f"word/part{i}.xml": _rnd_text(30000, i) for i in range(1, 6)}
    files["[Content_Types].xml"] = b"<Types/>" * 50
    files["data/blob.bin"] = urandom(20000)
    raw = make_zip(files)
    enc = tmp_path / "in" / "report.docx.locked"
    enc.parent.mkdir()
    enc.write_bytes(_clobber(raw, 0, 12000))              # header-only encryption
    before = enc.read_bytes()
    out = tmp_path / "out"
    res = salvage_file(enc, out)
    assert res.method == "zip_members" and 0 < res.recovered_bytes <= res.total_bytes
    members = list((out / "report.docx.members").rglob("*.xml"))
    assert members, res.notes
    for m in members:
        key = m.relative_to(out / "report.docx.members").as_posix()
        assert m.read_bytes() == files[key]
    assert any("Lost members" in n for n in res.notes)
    assert zipfile.ZipFile(out / "report.docx.salvaged.zip").testzip() is None
    assert enc.read_bytes() == before                      # input untouched


def test_zip_with_appended_footer_and_prefix_shift(tmp_path):
    files = {"a.txt": _rnd_text(5000), "b.txt": _rnd_text(5000, 3)}
    raw = make_zip(files)
    enc = tmp_path / "x.zip.enc"
    enc.write_bytes(urandom(100) + raw + urandom(300))     # ransomware prefix + footer
    res = salvage_file(enc, tmp_path / "o")
    assert res.method == "zip_members" and res.recovered_bytes > 0
    assert (tmp_path / "o" / "x.zip.members" / "a.txt").read_bytes() == files["a.txt"]


def test_zip_zip_slip_name_is_blocked(tmp_path):
    raw = make_zip({"../../evil.txt": _rnd_text(2000), "ok.txt": _rnd_text(2000, 2)})
    enc = tmp_path / "s.zip"
    enc.write_bytes(raw)
    salvage_file(enc, tmp_path / "o")
    assert not (tmp_path / "evil.txt").exists() and not (tmp_path / "o" / "evil.txt").exists()
    assert (tmp_path / "o" / "s.zip.members" / "ok.txt").exists()


def test_jpeg_partial_prefix(tmp_path):
    jpg = make_jpeg(30000)
    enc = tmp_path / "in" / "photo.jpg.locked"
    enc.parent.mkdir()
    enc.write_bytes(jpg[:12000] + urandom(len(jpg) - 12000))   # tail encrypted
    res = salvage_file(enc, tmp_path / "o")
    assert res.method == "jpeg_partial"
    out = (tmp_path / "o" / "photo.jpg.salvaged.jpg").read_bytes()
    assert out[:12000 - 300] == jpg[:12000 - 300] and out.endswith(b"\xff\xd9")
    # Random tail bytes can look like valid scan data (FF 00 / FF Dn) for a while,
    # so the walk can run some bytes past the intact prefix. That is expected.
    assert 10000 < res.recovered_bytes <= 16000


def test_jpeg_embedded_thumbnail_when_header_encrypted(tmp_path):
    thumb = make_jpeg(3000)
    main = make_jpeg(20000)
    # Main header is encrypted; the thumbnail sits later in the file (like EXIF data).
    blob = urandom(600) + b"\x00" * 50 + thumb + b"\x00" * 20 + main[600:]
    enc = tmp_path / "p.jpeg.enc"
    enc.write_bytes(blob)
    res = salvage_file(enc, tmp_path / "o")
    assert res.method == "jpeg_embedded"
    assert (tmp_path / "o" / "p.jpeg.embedded1.jpg").read_bytes() == thumb


def test_png_partial_and_intact(tmp_path):
    png = make_png(64, 64)
    good = tmp_path / "g.png"
    good.write_bytes(png + urandom(64))
    assert salvage_file(good, tmp_path / "o1").method == "png_intact"
    enc = tmp_path / "b.png.locked"
    enc.write_bytes(png[:6000] + urandom(len(png) - 6000))
    res = salvage_file(enc, tmp_path / "o2")
    assert res.method == "png_partial" and res.recovered_bytes < 6000
    out = (tmp_path / "o2" / "b.png.salvaged.png").read_bytes()
    assert out.startswith(b"\x89PNG") and out.endswith(b"IEND\xaeB`\x82")


def test_sqlite_intact_pages(tmp_path):
    db = tmp_path / "src.db"
    make_sqlite(db)
    raw = db.read_bytes()
    assert len(raw) > 10 * 4096
    enc = tmp_path / "in" / "app.db.locked"
    enc.parent.mkdir()
    enc.write_bytes(urandom(4096 * 3) + raw[4096 * 3:])     # first 3 pages encrypted
    res = salvage_file(enc, tmp_path / "o")
    assert res.method == "sqlite_pages"
    npages = len(raw) // 4096
    assert res.recovered_bytes >= (npages - 8) * 4096
    out = tmp_path / "o" / "app.db.salvaged.sqlite"
    con = sqlite3.connect(out)                                   # opens: header was rebuilt
    assert con.execute("PRAGMA page_count").fetchone()[0] == npages
    con.close()


def test_text_regions(tmp_path):
    t1, t2 = _rnd_text(20000, 1), _rnd_text(20000, 2)
    enc = tmp_path / "in" / "notes.txt.locked"
    enc.parent.mkdir()
    enc.write_bytes(t1 + urandom(10000) + t2)
    res = salvage_file(enc, tmp_path / "o")
    assert res.method == "text_regions"
    text = (tmp_path / "o" / "notes.txt.salvaged.txt").read_text()
    assert t1[1000:1100].decode() in text and t2[5000:5100].decode() in text
    assert 35000 < res.recovered_bytes <= 40000
    assert len(res.regions) == 2


def test_container_intact_ranges_and_sparse_image(tmp_path):
    parts = [urandom(40000), b"\x00" * 20000, _rnd_text(40000), urandom(30000)]
    img = tmp_path / "in" / "disk-flat.vmdk.args"
    img.parent.mkdir()
    img.write_bytes(b"".join(parts))
    res = salvage_file(img, tmp_path / "o", extract_ranges=True)
    assert res.method == "intact_ranges"
    report = json.loads((tmp_path / "o" / "disk-flat.vmdk.ranges.json").read_text())
    states = [r["state"] for r in report["regions"]]
    assert states[0] == "high" and "plain" in states and "zero" in states
    sparse = tmp_path / "o" / "disk-flat.vmdk.salvaged.img"
    assert sparse.stat().st_size == res.total_bytes
    assert sparse.read_bytes()[61440:98304] == parts[2][1440:38304]


def test_fully_encrypted_file_is_honest(tmp_path):
    enc = tmp_path / "in" / "a.docx.locked"
    enc.parent.mkdir()
    enc.write_bytes(urandom(50000))
    res = salvage_file(enc, tmp_path / "o")
    assert res.recovered_bytes == 0 and res.method == "none" and res.output is None
    assert any("Nothing is recoverable" in n for n in res.notes)


def test_dry_run_writes_nothing_and_output_dir_rules(tmp_path):
    enc = tmp_path / "a.txt.locked"
    enc.write_bytes(_rnd_text(5000) + urandom(5000))
    res = salvage_file(enc, None)
    assert res.recovered_bytes > 0 and res.output is None
    assert [p.name for p in tmp_path.iterdir()] == ["a.txt.locked"]
    with pytest.raises(ValueError):
        salvage_file(enc, tmp_path)           # same folder as the input


def test_salvage_path_folder(tmp_path):
    d = tmp_path / "in"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "n.txt.enc").write_bytes(_rnd_text(6000) + urandom(6000))
    (d / "r.bin").write_bytes(urandom(9000))
    out = salvage_path(d, tmp_path / "o")
    assert len(out) == 2 and sum(r.recovered_bytes > 0 for _, r in out) == 1
    assert salvage.classify_regions(d / "r.bin")[0][0].state == "high"
