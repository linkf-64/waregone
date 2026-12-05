"""ZIP, OOXML and OLE scanning with limits."""
import io
import struct
import zipfile

from test_detect_samples import home, make_zip  # noqa: F401

from waregone import scanner
from waregone.detect.archives import ArchiveLimits, get_olevba
from waregone.scanner import Scanner

CT = b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'


def scan(tmp_path, name, data, **kw):
    p = tmp_path / name
    p.write_bytes(data)
    return Scanner(clamav=False, **kw).scan_file(p)


def test_eicar_inside_zip_reports_member_path(home, tmp_path):
    f = scan(tmp_path, "docs.zip", make_zip({"readme.txt": b"hi", "sub/eicar.com": scanner.EICAR}))
    assert f.verdict == "malicious"
    assert any("docs.zip!sub/eicar.com" in r for r in f.reasons)
    assert f.details["members_flagged"][0]["path"].endswith("docs.zip!sub/eicar.com")


def test_clean_zip(home, tmp_path):
    f = scan(tmp_path, "ok.zip", make_zip({"a.txt": b"hello", "b.py": b"print(1)"}))
    assert f.verdict == "clean"


def test_nested_zip_path_and_depth_limit(home, tmp_path):
    inner = make_zip({"eicar.com": scanner.EICAR})
    mid = make_zip({"inner.zip": inner})
    f = scan(tmp_path, "outer.zip", make_zip({"mid.zip": mid}))
    assert f.verdict == "malicious"
    assert any("outer.zip!mid.zip!inner.zip!eicar.com" in r for r in f.reasons)
    f = scan(tmp_path, "outer2.zip", make_zip({"mid.zip": mid}), archive_limits=ArchiveLimits(max_depth=1))
    assert f.verdict != "malicious"
    assert any("too deep" in r for r in f.reasons)


def test_member_count_limit(home, tmp_path):
    members = {f"f{i}.txt": b"x" for i in range(20)}
    members["z_eicar.com"] = scanner.EICAR  # beyond the limit, not read
    f = scan(tmp_path, "many.zip", make_zip(members), archive_limits=ArchiveLimits(max_members=10))
    assert any("limit 10" in r for r in f.reasons)
    assert f.verdict != "malicious"


def test_zip_bomb_ratio_is_flagged_and_not_read(home, tmp_path):
    f = scan(tmp_path, "bomb.zip", make_zip({"zeros.bin": b"\0" * (30 << 20)}))
    assert any("Possible zip bomb" in r for r in f.reasons)


def test_total_size_budget(home, tmp_path):
    data = make_zip({"a.txt": b"A" * 1000, "b.txt": b"B" * 1000, "eicar.com": scanner.EICAR})
    f = scan(tmp_path, "t.zip", data, archive_limits=ArchiveLimits(max_total_size=1500))
    assert f.details.get("skipped_large", 0) >= 1


def test_lying_header_does_not_read_more_than_declared(home, tmp_path):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("a.bin", b"A" * 5000)
    raw = bytearray(bio.getvalue())
    # shrink declared uncompressed size in local and central headers (stored: sizes equal)
    for sig, off in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
        i = raw.find(sig)
        raw[i + off:i + off + 4] = struct.pack("<I", 100)
    f = scan(tmp_path, "lie.zip", bytes(raw))
    # zipfile never returns more bytes than the declared size, so reads stay bounded
    assert f.verdict == "clean" and not f.details.get("zip_error")


def test_encrypted_member_flag(home, tmp_path):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as zf:
        zf.writestr("s.txt", b"secret")
    raw = bytearray(bio.getvalue())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        i = raw.find(sig)
        raw[i + off] |= 1
    f = scan(tmp_path, "enc.zip", bytes(raw))
    assert any("encrypted member" in r for r in f.reasons)


def test_path_traversal_names(home, tmp_path):
    f = scan(tmp_path, "t.zip", make_zip({"../../etc/cron.d/x": b"x"}))
    assert any("path traversal" in r for r in f.reasons)


def test_ooxml_with_vba_project_is_flagged(home, tmp_path):
    docm = make_zip({"[Content_Types].xml": CT, "word/document.xml": b"<w/>",
                     "word/vbaProject.bin": b"\xd0\xcf\x11\xe0not really ole"})
    f = scan(tmp_path, "invoice.docm", docm)
    assert any("VBA macro project" in r for r in f.reasons)
    assert f.score >= 40
    f = scan(tmp_path, "invoice.docx", docm)   # macro in a macro-free extension
    assert f.verdict == "malicious"
    assert any("macro-free extension" in r for r in f.reasons)


def test_clean_ooxml(home, tmp_path):
    docx = make_zip({"[Content_Types].xml": CT, "word/document.xml": b"<w/>"})
    assert scan(tmp_path, "a.docx", docx).verdict == "clean"


def test_ooxml_inside_zip_reports_member(home, tmp_path):
    docm = make_zip({"[Content_Types].xml": CT, "word/vbaProject.bin": b"x"})
    f = scan(tmp_path, "mail.zip", make_zip({"invoice.docx": docm}))
    assert f.verdict == "malicious"
    assert any("mail.zip!invoice.docx" in r for r in f.reasons)


def test_remote_template_injection(home, tmp_path):
    rels = (b'<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
            b'relationships/attachedTemplate" Target="http://evil.example/t.dotm" TargetMode="External"/></Relationships>')
    f = scan(tmp_path, "r.docx", make_zip({"[Content_Types].xml": CT, "word/_rels/settings.xml.rels": rels}))
    assert any("Remote template injection" in r for r in f.reasons)


def test_ole_file_without_oletools_fallback(home, tmp_path, monkeypatch):
    from waregone.detect import archives
    monkeypatch.setattr(archives, "get_olevba", lambda: None)
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 100 + "VBA".encode("utf-16le") + b"\0" * 50
    f = scan(tmp_path, "old.doc", ole)
    assert any("Possible VBA macros" in r for r in f.reasons)


def test_ole_macros_with_oletools_mocked(home, tmp_path, monkeypatch):
    from waregone.detect import archives

    class FakeParser:
        def __init__(self, filename, data=None): pass
        def detect_vba_macros(self): return True
        def analyze_macros(self, show_decoded_strings=False):
            return [("AutoExec", "Document_Open", "x"), ("Suspicious", "Shell", "x"),
                    ("Suspicious", "CreateObject", "x"), ("IOC", "http://evil.example", "x")]
        def close(self): pass

    class FakeMod:
        VBA_Parser = FakeParser

    monkeypatch.setattr(archives, "get_olevba", lambda: FakeMod)
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 200
    f = scan(tmp_path, "m.doc", ole)
    r = " | ".join(f.reasons)
    assert "Contains VBA macros" in r and "Document_Open" in r and "CreateObject" in r
    assert f.verdict == "malicious"


def test_oletools_import_is_guarded():
    get_olevba()  # must not raise whether or not oletools is installed
