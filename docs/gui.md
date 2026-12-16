# Waregone desktop application

The desktop application gives you a window for scans, quarantine, real-time protection and ransomware recovery.
It uses PySide6.

## Install and start

1. Install the application with the GUI extra.

   ```bash
   pip install -e ".[full,gui]"
   ```

2. Start the application.

   ```bash
   waregone gui
   ```

The command `waregone` works without PySide6.
Only the command `waregone gui` needs it.
If PySide6 is not installed, the command prints a message and stops with exit code 2.

## Where Waregone keeps data

| Item | Location |
|---|---|
| Settings | `$WAREGONE_HOME/gui.json` |
| Default quarantine vault | `$WAREGONE_HOME/quarantine` |

If `WAREGONE_HOME` is not set, Waregone uses `~/.waregone`.

## Pages

### Dashboard

The dashboard shows five cards.

* Real-time protection: on, off, or not available.
* Background agent: service status and alert count.
* Last scan: time, result and number of files.
* Quarantine: number of items.
* Signatures: distinct hashes, rule files, last successful update and recent errors. The dashboard warns you after seven days.

**Scan history** shows up to 20 local summaries. A retry updates the original row.
The history contains counts, times, results and the engine. It excludes file paths.
**Export CSV** saves these summaries. **Clear history** also resets the last scan card.
Clear the checkbox to pause history. The last scan card still updates.

Two buttons start a scan.

* **Quick scan** checks Downloads, Desktop, Documents and the temp folder. Folders that do not exist are skipped.
* **Scan a folder** asks you for one folder.

### Scan

1. Click **Add files...** or **Add folder...**.
2. Set the threshold. A file is malicious when its score reaches the threshold.
3. Click **Start scan**.
4. Watch the file count and the current file. Click **Cancel** to stop.

The table shows each finding with its verdict colour, score, path and reasons.
Enter part of a path or reason in the search box. The search ignores case and works with the verdict filter.
The counter shows how many table rows match. Clear the search to see all rows for the selected verdict.
The table shows up to 100 clean files with incomplete checks. The totals include all files.
**View errors** lists file and rule errors. **Retry errors** checks failed paths again and keeps earlier threats.
The dashboard shows **Scan incomplete** if checks failed or stopped early.
Select **Partly checked** in the **Show** list to see files with incomplete checks.

Select a row for these actions.

* **Quarantine selected**: moves the file into the vault. The application asks first.
* **Open containing folder**: opens the folder in your file manager.
* **Copy SHA-256**: copies the hash to the clipboard.

You can export the scan without a selection.

**Copy summary** copies the version, time, engine, status and totals to the clipboard.
It excludes file paths, hashes and error details. The totals cover the entire scan.

* **Export JSON report...**: saves the list of results.
* **Full JSON report...** adds the app and schema versions, targets, threshold, UTC times, engine, status, counts and errors.
  The full report includes every partial result, even after the table reaches its limit.
  `partial_rows_omitted` counts rows that the table omits. Search and verdict filters affect only the display.

### Quarantine

The table lists all items in the vault.
You can search by name, original path, full SHA-256, ID or reason.
The search stays active after a refresh. Only a visible item can be restored or deleted.

* **Restore** puts the file back at its original path. The application asks first.
* **Restore to...** puts the file in a folder that you choose.
* **Delete** removes the item for good. The application asks first.

If a file already exists at the restore path, the application asks again.
If you agree, it renames the old file with the suffix `.waregone-old-<time>`.
It does not delete the old file.

### Real-time protection

1. Click **Add folder...** for each folder to watch.
2. Choose a response mode.

   | Mode | Effect |
   |---|---|
   | alert | Shows an event only. |
   | suspend | Suspends the process that causes the event. |
   | kill | Ends the process at once. |

3. Set **Canary files** and **Auto-quarantine** as you need.
4. Click **Start protection**.

WARNING: Kill mode ends a process without warning. You can lose unsaved work. A wrong detection can stop a harmless program. The application shows a warning and asks you to confirm before it starts in kill mode.

The event table shows live events from the monitor.
The monitor runs in a background thread.
The application passes each event to the window with a Qt signal.

If your desktop has a system tray, the application shows a notification for these events:

* `malware`
* `mass_encryption`
* `canary_touched`

If **Minimize to tray** is on and protection runs, closing the window hides it in the tray.
Use the tray menu entry **Quit** to stop the application.

If the module `waregone.realtime` is missing, the page shows "not available in this build".

### Ransomware recovery

The page shows this message at all times:

> Strong ransomware (AES, RSA, ChaCha) cannot be decrypted without the attacker's key.

The page has two steps.

**Step 1: analyze**

1. Choose the folder that holds the encrypted files.
2. Click **Analyze**.

The report shows family candidates, ransom notes, snapshots, decryptor links and the next steps.
**Save analysis...** saves the report with its source folder, date, recommendations and web links.
Choose a new text file outside the encrypted folder. A change of source clears the previous report.
Click a link to open it in your browser.
The application opens only `http` and `https` links.

**Step 2: recover**

1. Choose an output folder.
2. Start one action.

| Action | Use it when |
|---|---|
| Restore from snapshot | A snapshot of the folder exists. |
| Salvage files | Files are damaged or only partly encrypted. |
| Break weak crypto | You have one original file and its encrypted copy. |

The application refuses an output folder that is the encrypted folder, inside it, or a parent of it.
**Save visible log...** saves up to 5,000 lines from this session in a new text file.
The log can contain file paths. Each action records its source, time and result.

Recovery never changes the encrypted originals. **Cancel** stops recovery between files. Waregone keeps the files it already wrote.

If the module `waregone.recovery` is missing, the page shows "not available in this build".
Basic mode still works.
It identifies the family with `waregone.ransomware.identify`.
It breaks a repeating XOR key with the existing XOR recovery.

### Settings

| Setting | Meaning |
|---|---|
| Vault folder | Where quarantined files go. |
| Rust scan workers | Automatic uses the default thread count. Select 1 to reduce memory use. |
| Scan threshold | Default score for a malicious verdict. |
| VirusTotal API key | Stored on your computer. The field is masked. This version does not send the key anywhere. |
| Theme | light, dark or system. |

**Last update details** shows the last attempt, last success and any errors after a restart.

The button **Update signatures** downloads new signatures with `waregone.detect.updates.update_signatures`.
If that module does not exist, the button is off.

The settings file can hold your API key in plain text.
On Linux, the application sets the file mode to 600.

### About

The page shows the version and the honest limits of Waregone.

## Background work

Scans, recovery actions, signature updates, and monitor start and stop run in worker threads.
The window stays responsive.
Long jobs show progress and have a **Cancel** button.

## Linux desktop entry

The Linux installer adds Waregone to the application menu. See the [installation guide](app.md).

Use the manual steps only if you run Waregone from source without the installer.

1. Save this text as `~/.local/share/applications/waregone.desktop`.

```ini
[Desktop Entry]
Type=Application
Name=Waregone
Comment=Malware detection and ransomware recovery
Exec=waregone gui
Icon=security-high
Terminal=false
Categories=System;Security;
```

2. Set `Exec` to the full path of your `waregone` command followed by `gui`.

## Limits

* Waregone is a prototype. It does not replace a maintained antivirus product.
* Detection is static. Waregone does not run the files it checks.
* Real-time protection reacts after a file changes.
* Recovery works only with snapshots, backups, weak schemes and released keys.
* Do not pay a ransom. Keep the encrypted files.

## Tests

Run the GUI tests without a display.

```bash
QT_QPA_PLATFORM=offscreen python -m pytest -q tests/test_gui_app.py tests/test_gui_guards.py
```
