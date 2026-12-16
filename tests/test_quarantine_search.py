"""Offscreen quarantine search tests with ordinary text files."""
import hashlib
import json

import pytest

from test_gui_app import isolated_home, make_window, patch_dialogs, qapp  # noqa: F401
from waregone.quarantine import Quarantine


@pytest.fixture
def vault_page(tmp_path, monkeypatch):
    window = make_window(tmp_path)
    vault = Quarantine(window.settings.vault)
    folder = tmp_path / "Reports"
    folder.mkdir()
    first = folder / "Invoice.txt"
    first.write_text("example")
    first_id = vault.add(first, ["Manual review", "Example reason"])
    second = tmp_path / "notes.txt"
    second.write_text("other")
    vault.add(second)
    calls = patch_dialogs(monkeypatch)
    window.show_page(2)
    yield window.quarantine, vault, first_id, calls
    window.close()


def test_search_all_metadata_and_clear(vault_page):
    page, _, first_id, _ = vault_page
    digest = hashlib.sha256(b"example").hexdigest()
    assert page.search.isClearButtonEnabled()
    for query in (" Invoice.TXT ", "reports", first_id, digest[-25:].upper(), "EXAMPLE reason"):
        page.search.setText(query)
        assert page.match_count.text() == "1 of 2 items"
        visible = [r for r in range(2) if not page.table.isRowHidden(r)]
        assert len(visible) == 1
        assert page.table.item(visible[0], 0).text() == first_id
        assert page.table.item(visible[0], 3).toolTip() == digest
    page.search.clear()
    assert page.match_count.text() == "2 of 2 items"


def test_hidden_selection_cannot_restore_or_delete(vault_page):
    page, vault, _, calls = vault_page
    page.table.selectRow(0)
    assert page.delete_btn.isEnabled()
    page.search.setText("no results anywhere")
    assert page.match_count.text() == "0 of 2 items"
    assert not page.delete_btn.isEnabled()
    assert not page.restore_btn.isEnabled()
    assert not page.restore_to_btn.isEnabled()
    page.table.selectRow(0)
    assert not page.restore_selected()
    page.restore_to()
    assert not page.delete_selected()
    assert not calls["confirm"]
    assert len(list(vault.list())) == 2


def test_filter_survives_refresh_and_handles_old_metadata(vault_page):
    page, vault, first_id, _ = vault_page
    page.search.setText("invoice.txt")
    meta = vault.vault / f"{first_id}.json"
    item = json.loads(meta.read_text())
    del item["sha256"], item["reasons"]
    meta.write_text(json.dumps(item))
    page.refresh()
    assert page.match_count.text() == "1 of 2 items"
    row = next(i for i in range(2) if not page.table.isRowHidden(i))
    page.table.selectRow(row)
    assert page.delete_selected()
    assert page.match_count.text() == "0 of 1 items"
    assert not page.delete_btn.isEnabled()
    page.search.clear()
    assert page.match_count.text() == "1 of 1 items"
