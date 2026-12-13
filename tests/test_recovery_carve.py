import os
import struct

import pytest
from _recovery_samples import make_jpeg, make_png, make_zip

from waregone.recovery.carve import carve_image

PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n" + b"x" * 3000 + b"\ntrailer\n<<>>\n%%EOF\n"


def _gif() -> bytes:
    hdr = b"GIF89a" + struct.pack("<HHBBB", 4, 4, 0x80, 0, 0) + bytes(6)      # 2-colour table
    img = b"\x2c" + struct.pack("<HHHHB", 0, 0, 4, 4, 0) + b"\x02" + b"\x03\x4c\x01\x00" + b"\x00"
    return hdr + img + b"\x3b"


def _build_image(tmp_path):
    jpg, png = make_jpeg(9000), make_png(48, 48)
    docx = make_zip({"word/document.xml": b"<w/>" * 800, "[Content_Types].xml": b"<T/>"})
    pieces = [("jpg", jpg), ("png", png), ("pdf", PDF), ("docx", docx), ("gif", _gif())]
    img = bytearray(os.urandom(512 * 7))
    offsets = {}
    for name, data in pieces:
        while len(img) % 512:
            img += b"\x00"
        offsets[name] = len(img)
        # Garbage after each file, like old disk data. It starts with 0xFF: a random
        # "\r" or "\n" right after "%%EOF" is part of the PDF for the carver (flaky test).
        img += data + b"\xff" + os.urandom(999)
    p = tmp_path / "disk.img"
    p.write_bytes(bytes(img))
    return p, dict(pieces), offsets


def test_carve_synthetic_image(tmp_path):
    img, pieces, offsets = _build_image(tmp_path)
    before = img.read_bytes()
    out = tmp_path / "out"
    res = carve_image(img, out)
    by_off = {f.offset: f for f in res.files}
    for name, data in pieces.items():
        f = by_off[offsets[name]]
        assert f.type == name
        assert open(f.path, "rb").read() == data
    assert img.read_bytes() == before            # image never changed
    assert any("no names" in n.lower() for n in res.notes)


def test_carve_types_filter_and_unaligned(tmp_path):
    img, pieces, offsets = _build_image(tmp_path)
    res = carve_image(img, tmp_path / "o", types=["png"])
    assert [f.type for f in res.files] == ["png"]
    # unaligned header is ignored by default and found with align=1
    raw = b"\x01" * 100 + pieces["png"]
    (tmp_path / "u.img").write_bytes(raw)
    assert carve_image(tmp_path / "u.img", tmp_path / "o2").files == []
    assert len(carve_image(tmp_path / "u.img", tmp_path / "o3", align=1).files) == 1


def test_carve_nothing_found_is_honest(tmp_path):
    (tmp_path / "r.img").write_bytes(os.urandom(100000))
    res = carve_image(tmp_path / "r.img", tmp_path / "o")
    assert res.files == [] and any("No whole files" in n for n in res.notes)


def test_carve_rejects_truncated_and_bad_args(tmp_path):
    jpg = make_jpeg(9000)
    (tmp_path / "t.img").write_bytes(jpg[:5000] + os.urandom(5000))
    assert carve_image(tmp_path / "t.img", tmp_path / "o").files == []
    with pytest.raises(ValueError):
        carve_image(tmp_path / "t.img", tmp_path / "o", types=["exe"])
    with pytest.raises(ValueError):                 # output next to the image
        carve_image(tmp_path / "t.img", tmp_path)
