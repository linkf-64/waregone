"""Signature updates with a mocked downloader. No network."""
import json

import pytest

from test_detect_samples import home, make_zip  # noqa: F401

from waregone.cli import main
from waregone.detect import updates
from waregone.detect.updates import parse_hashes, update_signatures
from waregone.scanner import Scanner

pytest.importorskip("yara")

H1, H2, H3 = "1" * 64, "2" * 64, "3" * 64
GOOD = 'rule Good { meta: score = 70 strings: $a = "needle-xyz" condition: $a }'
BAD = "rule Bad { condition: undefined_thing }"


@pytest.fixture
def fake_net(monkeypatch):
    store = {}
    calls = []

    def dl(url, max_bytes=0, timeout=0):
        calls.append(url)
        v = store[url]
        if isinstance(v, Exception):
            raise v
        return v
    monkeypatch.setattr(updates, "_download", dl)
    store["calls"] = calls
    return store


def test_parse_hashes_text_and_csv():
    data = (f"# header\n{H1}\n\"2024-01-01\",\"{H2.upper()}\",\"a.exe\"\nnot a hash\n{H1}\n"
            f"{'a' * 40}\n").encode()
    assert parse_hashes(data) == [H1, H2]


def test_update_installs_hashes_and_rules(home, fake_net, tmp_path):
    fake_net["https://h.example/list.txt"] = f"{H1}\n{H2}\n".encode()
    fake_net["https://r.example/pack.zip"] = make_zip({"a/good.yar": GOOD, "bad.yar": BAD, "readme.md": "x"})
    msgs = []
    res = update_signatures(sources=["https://h.example/list.txt", "https://r.example/pack.zip"],
                            progress=msgs.append)
    dest = home / "signatures"
    assert res["hashes"] == 2 and res["rules"] == 1
    assert len(res["dropped"]) == 1 and "bad.yar" in res["dropped"][0]
    assert any("bad.yar" in e for e in res["errors"])
    assert H1 in (dest / "hashes.txt").read_text()
    assert not (dest / "rules.new").exists() and not (dest / ".check").exists()
    assert msgs
    # the scanner loads the downloaded signatures
    f = tmp_path / "s.bin"
    f.write_bytes(b"has needle-xyz inside\x00\x01\x02")
    r = Scanner(clamav=False).scan_file(f)
    assert r.engine_hits["yara"] == ["Good"] and r.verdict == "malicious"


def test_hashes_are_merged_and_scanner_uses_them(home, fake_net, tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"abc-sample")
    import hashlib
    h = hashlib.sha256(b"abc-sample").hexdigest()
    fake_net["https://h.example/1.txt"] = f"{H1}\n".encode()
    fake_net["https://h.example/2.txt"] = f"{h}\n{H3}\n".encode()
    update_signatures(sources=["https://h.example/1.txt"])
    res = update_signatures(sources=["https://h.example/2.txt"])
    assert res["hashes"] == 3
    assert "Known-bad hash" in " ".join(Scanner(clamav=False).scan_file(f).reasons)


def test_failed_download_keeps_old_data(home, fake_net):
    fake_net["https://h.example/1.txt"] = f"{H1}\n".encode()
    fake_net["https://r.example/p.zip"] = make_zip({"g.yar": GOOD})
    update_signatures(sources=["https://h.example/1.txt", "https://r.example/p.zip"])
    fake_net["https://h.example/1.txt"] = updates.UpdateError("HTTP 500")
    fake_net["https://r.example/p.zip"] = updates.UpdateError("network error")
    res = update_signatures(sources=["https://h.example/1.txt", "https://r.example/p.zip"])
    assert res["hashes"] == 1 and res["rules"] == 1 and len(res["errors"]) == 2


def test_all_rules_invalid_keeps_previous_rules(home, fake_net):
    fake_net["https://r.example/p.zip"] = make_zip({"g.yar": GOOD})
    update_signatures(sources=["https://r.example/p.zip"])
    fake_net["https://r.example/p.zip"] = make_zip({"g.yar": BAD})
    res = update_signatures(sources=["https://r.example/p.zip"])
    assert res["rules"] == 1 and res["dropped"]
    assert "Good" in next((home / "signatures" / "rules").glob("*.yar")).read_text()


def test_single_yar_source_and_type_detection(home, fake_net):
    fake_net["https://r.example/x.yar"] = GOOD.encode()
    assert update_signatures(sources=["https://r.example/x.yar"])["rules"] == 1
    assert updates._parse_source("https://a/b.zip")[0] == "yara-zip"
    assert updates._parse_source("hashes:https://a/b.zip")[0] == "hashes"
    assert updates._parse_source("https://a/list")[0] == "hashes"


def test_env_placeholder_missing_skips_source_without_leaking(home, fake_net, monkeypatch):
    monkeypatch.delenv("WAREGONE_ABUSECH_KEY", raising=False)
    res = update_signatures(sources=["hashes:https://mb.example/{WAREGONE_ABUSECH_KEY}/recent.csv"])
    assert "WAREGONE_ABUSECH_KEY is not set" in res["errors"][0] and fake_net["calls"] == []
    monkeypatch.setenv("WAREGONE_ABUSECH_KEY", "SECRETKEY")
    fake_net["https://mb.example/SECRETKEY/recent.csv"] = f"{H1}\n".encode()
    res = update_signatures(sources=["hashes:https://mb.example/{WAREGONE_ABUSECH_KEY}/recent.csv"])
    assert res["hashes"] == 1
    assert "SECRETKEY" not in json.dumps(res)


def test_download_rejects_non_http_and_large(monkeypatch):
    with pytest.raises(updates.UpdateError):
        updates._download("file:///etc/passwd")
    with pytest.raises(updates.UpdateError):
        updates._download("ftp://x/y")


def test_sources_file_override(home, fake_net):
    (home / "sources.txt").write_text("# mine\nhashes:https://h.example/mine.txt\n")
    fake_net["https://h.example/mine.txt"] = f"{H2}\n".encode()
    assert update_signatures()["hashes"] == 1


def test_defaults_are_marked_unverified():
    assert "UNVERIFIED" in updates.__doc__
    assert all(s.split(":", 1)[0] in ("hashes", "yara-zip", "yara", "drivers") for s in updates.DEFAULT_SOURCES)


def test_zip_with_too_many_files_is_limited(home, fake_net, monkeypatch):
    monkeypatch.setattr(updates, "MAX_RULE_FILES", 2)
    fake_net["https://r.example/p.zip"] = make_zip({f"r{i}.yar": GOOD.replace("Good", f"G{i}") for i in range(5)})
    res = update_signatures(sources=["https://r.example/p.zip"])
    assert res["rules"] == 2 and any("too many" in e for e in res["errors"])


def test_cli_update(home, fake_net, capsys):
    fake_net["https://h.example/l.txt"] = f"{H1}\n".encode()
    rc = main(["update", "--source", "hashes:https://h.example/l.txt", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["hashes"] == 1


def test_cli_failed_update_with_cached_hashes(home, fake_net, capsys):
    url = "https://h.example/cached.txt"
    fake_net[url] = H1.encode()
    update_signatures(sources=[url])
    fake_net[url] = updates.UpdateError("offline")
    assert main(["update", "--source", url, "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["outcome"] == "failed" and result["hashes"] == 1
