"""Ransomware recovery page: a two-step guided flow.

Step 1 analyses an encrypted folder. Step 2 runs recovery into a SEPARATE output folder.
The encrypted originals are never changed.
"""
from __future__ import annotations

import html
from collections import Counter
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from PySide6.QtWidgets import (QComboBox, QGroupBox, QHBoxLayout, QLabel, QLineEdit,
                               QPlainTextEdit, QProgressBar, QPushButton, QStackedWidget,
                               QTextBrowser, QVBoxLayout, QWidget)

from waregone import ransomware
from waregone.util import iter_files

from .. import backend, dialogs
from ..guards import is_web_url, validate_output_dir
from ..settings import Settings
from ..widgets import Page, heading, muted
from ..workers import TaskContext, Worker, start_worker

HONEST = ("Honest limits: strong ransomware (AES, RSA, ChaCha) cannot be decrypted without the "
          "attacker's key. Waregone cannot break it. These tools help only when a backup or "
          "snapshot exists, when the ransomware is weak, or when a free decryptor exists. "
          "Do not pay. Keep the encrypted files.")
BASIC_NOTICE = ("The advanced recovery module (waregone.recovery) is not available in this build. "
                "Basic mode: family identification and repeating-key XOR recovery only.")


def _finish(saved: int, issues: int) -> str:
    if not saved:
        return "No files recovered."
    return "Recovery incomplete." if issues else "Done."


def _decryption_result(results: list[dict], out: Path) -> tuple[list[str], str]:
    """Show the difference between verified files, partial data and failed attempts."""
    counts = Counter(item["status"] for item in results)
    saved = counts["ok"] + counts["unverified"] + counts["partial"]
    lines = [f"Saved {saved}/{len(results)} file(s) into {out}."]
    if counts:
        lines.append(", ".join(f"{key}: {count}" for key, count in sorted(counts.items())))
    for item in results:
        if item["status"] != "ok":
            reason = f" ({item['error']})" if item.get("error") else ""
            lines.append(f"{item['status']}: {item['file']}{reason}")
    return lines, _finish(saved, len(results) - counts["ok"])


def analyze_folder(enc: Path, api: SimpleNamespace | None) -> dict:
    """Analyse ``enc`` and return plain data for display. Runs in a worker thread."""
    ident = ransomware.identify(enc)
    res: dict[str, Any] = {
        "mode": "full" if api else "basic", "folder": str(enc),
        "candidates": list(ident.get("candidates", [])),
        "notes": list(ident.get("ransom_notes", [])),
        "snapshots": [], "salvageable": [], "breakable": None, "decryptors": [],
        "steps": list(ident.get("next_steps", [])), "errors": list(ident.get("errors", [])),
        "extensions": list(ident.get("top_extensions", [])),
    }
    if api is None:
        res["decryptors"] = [{"name": c["family"], "vendor": "", "url": "", "notes": c.get("decryptor", "")}
                             for c in res["candidates"]]
        return res
    plan = api.plan(enc)
    res["candidates"] = list(getattr(plan, "family_candidates", None) or res["candidates"])
    res["snapshots"] = list(getattr(plan, "snapshots", None) or [])
    res["salvageable"] = [str(s) for s in (getattr(plan, "salvageable", None) or [])]
    res["breakable"] = getattr(plan, "breakable", None)
    res["decryptors"] = [{"name": getattr(d, "name", ""), "vendor": getattr(d, "vendor", ""),
                          "url": getattr(d, "url", ""), "notes": getattr(d, "notes", "")}
                         for d in (getattr(plan, "decryptors", None) or [])]
    notes = getattr(plan, "ransom_notes", None)
    if notes:
        res["notes"] = [str(n) for n in notes]
    res["steps"] = list(getattr(plan, "steps", None) or res["steps"])
    return res


def render_plan_html(res: dict) -> str:
    """Build the HTML report for the analysis. All text is escaped; only http(s) links are active."""
    e = html.escape
    out = ["<h3>Family candidates</h3>"]
    if res["candidates"]:
        out.append("<ul>")
        for c in res["candidates"]:
            line = f"<b>{e(str(c.get('family', '?')))}</b> (score {e(str(c.get('score', '?')))})"
            if c.get("decryptor"):
                line += f" - {e(str(c['decryptor']))}"
            out.append(f"<li>{line}</li>")
        out.append("</ul>")
    else:
        out.append("<p>No known family matched. That does not mean the files are safe.</p>")
    out.append("<h3>Ransom notes found</h3>")
    out.append("<ul>" + "".join(f"<li>{e(n)}</li>" for n in res["notes"]) + "</ul>" if res["notes"]
               else "<p>None.</p>")
    out.append("<h3>Snapshots</h3>")
    if res["snapshots"]:
        out.append("<ul>" + "".join(
            f"<li>{e(str(getattr(s, 'source', '?')))}: {e(str(getattr(s, 'id', '?')))} "
            f"({e(str(getattr(s, 'created', '')))})</li>" for s in res["snapshots"]) + "</ul>")
    else:
        out.append("<p>No snapshot found.</p>")
    if res["mode"] == "full":
        out.append(f"<p>Salvageable files: {len(res['salvageable'])}. "
                   f"Weak crypto: {'maybe' if res['breakable'] else 'unknown' if res['breakable'] is None else 'unlikely'}.</p>")
    out.append("<h3>Decryptors</h3>")
    links = [d for d in res["decryptors"] if d["name"] or d["url"]]
    out.append("<ul>")
    for d in links:
        name = e(d["name"] or d["url"])
        title = f"<a href=\"{e(d['url'], quote=True)}\">{name}</a>" if is_web_url(d["url"]) else name
        vendor = f" ({e(d['vendor'])})" if d["vendor"] else ""
        notes = f" - {e(d['notes'])}" if d["notes"] else ""
        out.append(f"<li>{title}{vendor}{notes}</li>")
    out.append(f"<li><a href=\"{ransomware.NO_MORE_RANSOM}\">No More Ransom: free decryptors</a></li>")
    out.append(f"<li><a href=\"{ransomware.ID_RANSOMWARE}\">ID Ransomware: identify the family</a></li>")
    out.append("</ul><h3>Steps</h3><ol>" + "".join(f"<li>{e(str(s))}</li>" for s in res["steps"]) + "</ol>")
    if res["errors"]:
        out.append("<p>Read errors: " + e("; ".join(res["errors"][:5])) + "</p>")
    return "".join(out)


class RecoveryPage(Page):
    """Guided recovery."""

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self._api = backend.recovery()
        self.available = self._api is not None
        self._worker: Worker | None = None
        self.plan_result: dict | None = None
        lay = QVBoxLayout(self)
        lay.addWidget(heading("Ransomware recovery"))
        honest = QLabel(HONEST)
        honest.setWordWrap(True)
        honest.setObjectName("warn")
        self.honest_label = honest
        lay.addWidget(honest)
        self.unavailable_label = QLabel("" if self.available else BASIC_NOTICE)
        self.unavailable_label.setWordWrap(True)
        self.unavailable_label.setVisible(not self.available)
        lay.addWidget(self.unavailable_label)

        self.stack = QStackedWidget()
        lay.addWidget(self.stack, 1)
        self.stack.addWidget(self._build_step1())
        self.stack.addWidget(self._build_step2())

        nav = QHBoxLayout()
        self.back_btn = QPushButton("Back")
        self.next_btn = QPushButton("Next: recover files")
        self.back_btn.clicked.connect(lambda: self._goto(0))
        self.next_btn.clicked.connect(lambda: self._goto(1))
        nav.addStretch(1)
        nav.addWidget(self.back_btn)
        nav.addWidget(self.next_btn)
        lay.addLayout(nav)
        self._goto(0)

    # ----- step 1 -----
    def _build_step1(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(QLabel("<b>Step 1.</b> Choose the folder with the encrypted files."))
        row = QHBoxLayout()
        self.enc_edit = QLineEdit()
        self.enc_edit.setPlaceholderText("Encrypted folder")
        self.enc_btn = QPushButton("Browse...")
        self.analyze_btn = QPushButton("Analyze")
        self.save_plan_btn = QPushButton("Save analysis...")
        self.save_plan_btn.setEnabled(False)
        self.save_plan_btn.setToolTip("Save this analysis, its recommendations and links as a new text file.")
        row.addWidget(self.enc_edit, 1)
        row.addWidget(self.enc_btn)
        row.addWidget(self.analyze_btn)
        row.addWidget(self.save_plan_btn)
        lay.addLayout(row)
        self.report = QTextBrowser()
        self.report.setOpenExternalLinks(True)
        self.report.setHtml("<p>The analysis shows here. It reads the folder only.</p>")
        lay.addWidget(self.report, 1)
        self.enc_edit.textChanged.connect(self._clear_plan)
        self.save_plan_btn.clicked.connect(self.save_analysis)
        self.enc_btn.clicked.connect(self._browse_enc)
        self.analyze_btn.clicked.connect(self.analyze)
        return w

    def _browse_enc(self) -> None:
        d = dialogs.choose_dir(self, "Encrypted folder", str(Path.home()))
        if d:
            self.enc_edit.setText(d)

    def enc_dir(self) -> Path:
        """The encrypted folder typed or chosen by the user."""
        return Path(self.enc_edit.text().strip())

    def _clear_plan(self) -> None:
        self.plan_result = None
        self.save_plan_btn.setEnabled(False)
        self.report.setPlainText("Choose a folder and select Analyze.")
        self.snap_combo.clear()
        self.snap_btn.setEnabled(False)

    def save_analysis(self) -> bool:
        """Export the current analysis, including the destinations of web links."""
        plan = self.plan_result
        if self._worker or not plan or Path(plan["folder"]) != self.enc_dir():
            return False
        name = self._analyzed_at.strftime("waregone-analysis-%Y%m%d-%H%M%S.txt")
        dest = dialogs.save_file(self, "Save analysis as a new file", name, "Text (*.txt)")
        if not dest or plan is not self.plan_result:
            return False
        path = Path(dest)
        if self.enc_dir().resolve() in path.resolve().parents:
            dialogs.error(self, "Analysis export", "Save the analysis outside the encrypted folder.")
            return False
        lines = ["Waregone recovery analysis", f"Folder: {plan['folder']}",
                 f"Analyzed: {self._analyzed_at.isoformat(timespec='seconds')}",
                 f"Mode: {plan['mode']}", "", HONEST, ""]
        if plan["mode"] == "basic":
            lines.extend([BASIC_NOTICE, ""])
        lines.append(self.report.toPlainText())
        if len(plan["errors"]) > 5:
            lines.extend(["", "Additional read errors", *plan["errors"][5:]])
        lines.extend(["", "Web links"])
        for item in plan["decryptors"]:
            if is_web_url(item["url"]):
                lines.append(f"{item['name'] or 'Decryptor'}: {item['url']}")
        lines.extend([f"No More Ransom: {ransomware.NO_MORE_RANSOM}",
                      f"ID Ransomware: {ransomware.ID_RANSOMWARE}"])
        return self._save_text(path, "Analysis export", "\n".join(lines))

    def _save_text(self, path: Path, title: str, text: str) -> bool:
        try:
            with path.open("x", encoding="utf-8") as stream:
                stream.write(text + "\n")
        except FileExistsError:
            dialogs.error(self, title, "This file already exists. Choose a new file name.")
            return False
        except OSError as exc:
            dialogs.error(self, title, str(exc))
            return False
        return True

    def analyze(self) -> bool:
        """Run the analysis in a worker. Returns False if it did not start."""
        if self._worker:
            return False
        self._clear_plan()
        enc = self.enc_dir()
        if not self.enc_edit.text().strip() or not enc.is_dir():
            dialogs.error(self, "Analyze", "Choose an existing folder.")
            return False
        self.analyze_btn.setEnabled(False)
        self.enc_edit.setEnabled(False)
        self.enc_btn.setEnabled(False)
        self.report.setHtml("<p>Analyzing...</p>")
        api = self._api
        self._worker = start_worker(lambda ctx: analyze_folder(enc, api), on_done=self._on_plan,
                                    on_error=self._on_plan_error, on_finished=self._on_idle)
        return True

    def _on_plan(self, res: dict) -> None:
        if Path(res["folder"]) != self.enc_dir():
            return
        self._analyzed_at = datetime.now().astimezone()
        self.plan_result = res
        self.report.setHtml(render_plan_html(res))
        self.snap_combo.clear()
        for s in res["snapshots"]:
            self.snap_combo.addItem(f"{getattr(s, 'source', '?')} {getattr(s, 'id', '')} "
                                    f"{getattr(s, 'created', '')}", s)
        self._update_caps()

    def _on_plan_error(self, msg: str) -> None:
        self.report.setHtml(f"<p>Analysis failed: {html.escape(msg)}</p>")

    def _on_idle(self) -> None:
        self._worker = None
        self.analyze_btn.setEnabled(True)
        self.enc_edit.setEnabled(True)
        self.enc_btn.setEnabled(True)
        self._set_action_busy(False)

    # ----- step 2 -----
    def _build_step2(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(QLabel("<b>Step 2.</b> Choose an output folder, then pick one action. "
                             "Output never goes into the encrypted folder."))
        row = QHBoxLayout()
        self.out_edit = QLineEdit()
        self.out_edit.setPlaceholderText("Output folder (must be a different folder)")
        self.out_btn = QPushButton("Browse...")
        row.addWidget(self.out_edit, 1)
        row.addWidget(self.out_btn)
        lay.addLayout(row)
        self.out_btn.clicked.connect(self._browse_out)

        g1 = QGroupBox("A. Restore from a snapshot")
        l1 = QVBoxLayout(g1)
        self.snap_combo = QComboBox()
        self.snap_path = QLineEdit()
        self.snap_path.setPlaceholderText("Path inside the snapshot (relative)")
        self.snap_btn = QPushButton("Restore from snapshot")
        for x in (self.snap_combo, self.snap_path, self.snap_btn):
            l1.addWidget(x)
        g2 = QGroupBox("B. Salvage files")
        l2 = QVBoxLayout(g2)
        l2.addWidget(muted("Copies the readable parts of damaged or partly encrypted files."))
        self.salvage_btn = QPushButton("Salvage files")
        l2.addWidget(self.salvage_btn)
        g3 = QGroupBox("C. Break weak crypto (original + encrypted pair)")
        l3 = QVBoxLayout(g3)
        l3.addWidget(muted("Needs one file you still have in both forms. Works only for weak "
                           "schemes such as a repeating XOR key."))
        r3 = QHBoxLayout()
        self.orig_edit = QLineEdit()
        self.orig_edit.setPlaceholderText("Original file")
        self.orig_btn = QPushButton("...")
        self.pair_edit = QLineEdit()
        self.pair_edit.setPlaceholderText("Encrypted copy of it")
        self.pair_btn = QPushButton("...")
        for x in (self.orig_edit, self.orig_btn, self.pair_edit, self.pair_btn):
            r3.addWidget(x)
        l3.addLayout(r3)
        self.break_btn = QPushButton("Break and decrypt folder")
        l3.addWidget(self.break_btn)
        for g in (g1, g2, g3):
            lay.addWidget(g)

        ctl = QHBoxLayout()
        self.act_progress = QProgressBar()
        self.act_progress.setRange(0, 1)
        self.act_progress.setTextVisible(False)
        self.act_cancel = QPushButton("Cancel")
        self.act_cancel.setEnabled(False)
        ctl.addWidget(self.act_progress, 1)
        ctl.addWidget(self.act_cancel)
        self.save_log_btn = QPushButton("Save visible log...")
        self.save_log_btn.setToolTip("Save the latest 5,000 lines of this session as a new text file.")
        self.save_log_btn.setEnabled(False)
        self.save_log_btn.clicked.connect(self.save_log)
        ctl.addWidget(self.save_log_btn)
        lay.addLayout(ctl)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(5000)
        lay.addWidget(self.log, 1)

        self.snap_btn.clicked.connect(self.restore_snapshot)
        self.salvage_btn.clicked.connect(self.salvage)
        self.break_btn.clicked.connect(self.break_crypto)
        self.act_cancel.clicked.connect(self._cancel_action)
        self.orig_btn.clicked.connect(lambda: self._pick(self.orig_edit))
        self.pair_btn.clicked.connect(lambda: self._pick(self.pair_edit))
        self._update_caps()
        return w

    def _goto(self, step: int) -> None:
        self.stack.setCurrentIndex(step)
        self.back_btn.setVisible(step == 1)
        self.next_btn.setVisible(step == 0)

    def _update_caps(self) -> None:
        """Enable only the actions the installed modules can do."""
        api = self._api
        have_snaps = bool(api and api.snapshots and self.snap_combo.count())
        have_salv = bool(api and api.salvage)
        self.snap_btn.setEnabled(have_snaps)
        self.snap_btn.setToolTip("" if have_snaps else "No snapshot found, or not available in this build.")
        self.salvage_btn.setEnabled(have_salv)
        self.salvage_btn.setToolTip("" if have_salv else "Not available in this build.")
        self.break_btn.setEnabled(True)  # always: full breakers, or XOR fallback
        if self.plan_result and not self.snap_path.text():
            self.snap_path.setText(".")

    def _browse_out(self) -> None:
        d = dialogs.choose_dir(self, "Output folder", str(Path.home()))
        if d:
            self.out_edit.setText(d)

    def _pick(self, edit: QLineEdit) -> None:
        f = dialogs.choose_file(self, "Choose a file", str(Path.home()))
        if f:
            edit.setText(f)

    def _check_output(self) -> Path | None:
        """Validate folders. Shows an error dialog and returns None if not safe."""
        if not self.enc_edit.text().strip() or not self.enc_dir().is_dir():
            dialogs.error(self, "Recovery", "Choose the encrypted folder in step 1.")
            return None
        err = validate_output_dir(self.enc_dir(), self.out_edit.text())
        if err:
            dialogs.error(self, "Output folder", err)
            return None
        return Path(self.out_edit.text().strip())

    def save_log(self) -> bool:
        """Export the visible recovery history to a new file; never replace a source or result."""
        if self._worker or self.log.document().isEmpty():
            return False
        stamp = datetime.now().astimezone()
        name = stamp.strftime("waregone-recovery-%Y%m%d-%H%M%S.txt")
        dest = dialogs.save_file(self, "Save visible log as a new file", name, "Text (*.txt)")
        if not dest:
            return False
        text = (f"Waregone recovery log · {stamp.isoformat(timespec='seconds')}\n"
                "Current session, up to the latest 5,000 lines.\n\n" + self.log.toPlainText())
        return self._save_text(Path(dest), "Log export", text)

    def _set_action_busy(self, busy: bool) -> None:
        self.act_cancel.setEnabled(busy)
        self.save_plan_btn.setEnabled(not busy and self.plan_result is not None)
        self.save_log_btn.setEnabled(not busy and not self.log.document().isEmpty())
        self.act_progress.setRange(0, 0 if busy else 1)
        if not busy:
            self._update_caps()
        else:
            for b in (self.snap_btn, self.salvage_btn, self.break_btn):
                b.setEnabled(False)

    def _run_action(self, fn, action: str) -> bool:
        if self._worker:
            return False
        self._set_action_busy(True)
        self.log.appendPlainText(f"{datetime.now().astimezone().isoformat(timespec='seconds')} · {action}")
        self.log.appendPlainText(f"Source: {self.enc_dir()}")

        def run(ctx: TaskContext):
            lines, status = fn(ctx)
            return lines, "Cancelled." if ctx.cancelled else status

        self._worker = start_worker(run, on_item=self.log.appendPlainText, on_done=self._on_action_done,
                                    on_error=lambda m: self.log.appendPlainText(f"FAILED: {m}"),
                                    on_finished=self._on_idle)
        return True

    def _on_action_done(self, result: tuple[list[str], str]) -> None:
        lines, status = result
        for ln in lines or []:
            self.log.appendPlainText(str(ln))
        self.log.appendPlainText(status)

    def _cancel_action(self) -> None:
        if self._worker:
            self._worker.cancel()

    def shutdown(self) -> None:
        """Cancel a running job."""
        if self._worker:
            self._worker.cancel()

    # ----- actions -----
    def restore_snapshot(self) -> bool:
        """Restore a path from the chosen snapshot into the output folder."""
        out = self._check_output()
        if out is None or not self._api or not self._api.snapshots or self.snap_combo.currentIndex() < 0:
            return False
        snap = self.snap_combo.currentData()
        rel = Path(self.snap_path.text().strip() or ".")
        if rel.is_absolute() or ".." in rel.parts:
            dialogs.error(self, "Snapshot", "Use a relative path without '..'.")
            return False
        mod = self._api.snapshots

        def task(ctx: TaskContext):
            ctx.item(f"Restoring {rel} from snapshot {getattr(snap, 'id', '?')} ...")
            issues = 0

            def report(message: str) -> None:
                nonlocal issues
                issues += 1
                ctx.item(message)

            if hasattr(mod, "restore_with_report"):
                files = mod.restore_with_report(snap, rel, out, cancelled=lambda: ctx.cancelled,
                                                on_issue=report)
            else:
                files = mod.restore_from_snapshot(snap, rel, out, cancelled=lambda: ctx.cancelled)
            return [f"Restored {len(files)} file(s) into {out}. Issues: {issues}."], _finish(len(files), issues)

        return self._run_action(task, "Snapshot restore")

    def salvage(self) -> bool:
        """Salvage every file of the encrypted folder into the output folder."""
        out = self._check_output()
        if out is None or not self._api or not self._api.salvage:
            return False
        enc, mod = self.enc_dir(), self._api.salvage

        def task(ctx: TaskContext):
            processed = saved = reports = failed = 0
            for p in iter_files(enc):
                if ctx.cancelled:
                    break
                rel = p.relative_to(enc)
                processed += 1
                try:
                    result = mod.salvage_file(p, out / rel.parent)
                except (OSError, ValueError) as exc:
                    failed += 1
                    ctx.item(f"Failed: {rel} ({exc})")
                    continue
                if result.method == "intact_ranges":
                    reports += 1
                    ctx.item(f"{rel}: range report only.")
                elif result.method == "none":
                    ctx.item(f"{rel}: no data recovered.")
                else:
                    saved += 1
                    ctx.item(f"{rel}: {result.recovered_bytes}/{result.total_bytes} bytes ({result.method})")
            summary = (f"Processed {processed} file(s). Output: {out}. Files with recovered data: {saved}. "
                       f"Reports only: {reports}. No data: {processed - saved - reports - failed}. Failed: {failed}.")
            return [summary], _finish(saved, processed - saved)

        return self._run_action(task, "File salvage")

    def break_crypto(self) -> bool:
        """Find a weak key from an original+encrypted pair and decrypt the folder."""
        out = self._check_output()
        if out is None:
            return False
        orig, pair = Path(self.orig_edit.text().strip()), Path(self.pair_edit.text().strip())
        if not orig.is_file() or not pair.is_file():
            dialogs.error(self, "Break weak crypto", "Choose both the original and the encrypted file.")
            return False
        enc, api = self.enc_dir(), self._api
        ext = pair.name[len(orig.name):] if pair.name.startswith(orig.name) and pair.name != orig.name else None

        def task(ctx: TaskContext):
            a, b = orig.read_bytes(), pair.read_bytes()
            if api and api.breakers:
                br = api.breakers
                r = br.try_all(a, b)
                # One pair cannot prove keystream reuse. Try it as an unconfirmed candidate:
                # decrypt_files() then keeps only outputs that pass a file-magic check.
                if r is None and hasattr(br, "keystream_candidate"):
                    r = br.keystream_candidate(a, b)
                if r is None:
                    return ["No weak scheme found. This looks like strong encryption: it cannot be "
                            f"broken without the key. Check {ransomware.NO_MORE_RANSOM}"], "No files recovered."
                ctx.item(f"Found weak scheme: {getattr(r, 'method', '?')}"
                         + ("" if getattr(r, "verified", True) else " (unconfirmed)"))
                if hasattr(br, "decrypt_files"):
                    res = br.decrypt_files(r, enc, out, ext, cancelled=lambda: ctx.cancelled)
                    lines, status = _decryption_result(res, out)
                    if getattr(r, "note", ""):
                        lines.append(r.note)
                    return lines, status
                done = 0
                for p in iter_files(enc):
                    if ctx.cancelled:
                        break
                    if ext and not p.name.lower().endswith(ext.lower()):
                        continue
                    name = ransomware.original_name(p, ext)
                    dest = out / p.relative_to(enc).parent / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(r.decrypt(p.read_bytes()))
                    done += 1
                return [f"Decrypted {done} file(s) into {out}. Open a few to check them."], _finish(done, 0)
            key = ransomware.recover_xor_key(a, b)
            if key is None:
                return ["No repeating XOR key found. This looks like strong encryption: it cannot be "
                        f"decrypted without the key. Check {ransomware.NO_MORE_RANSOM}"], "No files recovered."
            ctx.item(f"Recovered a {len(key)}-byte XOR key.")
            res = ransomware.decrypt_folder(key, enc, out, ext, cancelled=lambda: ctx.cancelled)
            return _decryption_result(res, out)

        return self._run_action(task, "File decryption")
