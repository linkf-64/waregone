"""The Python quarantine: rollback, file modes and the SHA-256 check."""
from __future__ import annotations

import hashlib
import os
import stat
import sys

import pytest

from waregone import quarantine as qmod
from waregone.quarantine import DamagedItem, Quarantine


@pytest.fixture
def q(tmp_path):
    return Quarantine(tmp_path / "vault")


def test_failed_remove_leaves_nothing_in_the_vault(q, tmp_path, monkeypatch):
    f = tmp_path / "a.bin"
    f.write_bytes(b"content")

    def fail(_p):
        raise PermissionError("read-only folder")

    monkeypatch.setattr(qmod.os, "remove", fail)
    with pytest.raises(PermissionError):
        q.add(f)
    assert f.read_bytes() == b"content"
    assert list(q.vault.iterdir()) == []


def test_damaged_copy_is_not_restored(q, tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"content")
    qid = q.add(f, ["r"], "wrong hash from the caller")
    assert next(q.list())["sha256"] == hashlib.sha256(b"content").hexdigest()
    b = q.vault / f"{qid}.bin"
    good = b.read_bytes()
    b.write_bytes(bytes([good[0] ^ 1]) + good[1:])
    with pytest.raises(DamagedItem):
        q.restore(qid)
    assert not f.exists() and q.exists(qid) and b.exists()
    b.write_bytes(good)
    assert q.restore(qid).read_bytes() == b"content"
    assert list(q.vault.iterdir()) == []


def test_old_item_without_hash_restores(q, tmp_path):
    import json
    f = tmp_path / "a.bin"
    f.write_bytes(b"content")
    qid = q.add(f)
    m = q.vault / f"{qid}.json"
    m.write_text(json.dumps(dict(json.loads(m.read_text()), sha256="")))
    assert q.restore(qid).read_bytes() == b"content"


def test_content_larger_than_one_block(q, tmp_path):
    f = tmp_path / "a.bin"
    data = bytes(range(256)) * 10_000
    f.write_bytes(data)
    assert q.restore(q.add(f)).read_bytes() == data


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_modes(q, tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    q.add(f)
    assert stat.S_IMODE(os.stat(q.vault).st_mode) == 0o700
    assert {stat.S_IMODE(p.stat().st_mode) for p in q.vault.iterdir()} == {0o600}


def test_gui_puts_the_existing_file_back(tmp_path, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from waregone.gui import dialogs
    from waregone.gui.pages.quarantine import QuarantinePage
    from waregone.gui.settings import Settings

    app = QApplication.instance() or QApplication([])  # noqa: F841
    st = Settings(tmp_path / "gui.json")
    st.set("vault", str(tmp_path / "vault"))
    q = Quarantine(st.vault)
    f = tmp_path / "a.txt"
    f.write_bytes(b"old")
    qid = q.add(f)
    (q.vault / f"{qid}.bin").write_bytes(b"damaged")
    f.write_bytes(b"new")
    errors = []
    monkeypatch.setattr(dialogs, "confirm", lambda *a: True)
    monkeypatch.setattr(dialogs, "error", lambda p, t, x: errors.append(x))
    page = QuarantinePage(st)
    page.refresh()
    page.table.selectRow(0)
    assert page.restore_selected() is False
    assert "damaged" in errors[0]
    assert f.read_bytes() == b"new"
    assert [p.name for p in tmp_path.glob("a.txt*")] == ["a.txt"]
