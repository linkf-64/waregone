"""CLI tests for `waregone watch`."""
import json
import os
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

import pytest

from waregone import cli


@pytest.mark.skipif(sys.platform == "win32", reason="systemd quoting of Windows paths")
def test_print_service_systemd(capsys, tmp_path):
    rc = cli.main(["watch", "--print-service", "--service-format", "systemd", str(tmp_path),
                   "--response", "suspend", "--no-canaries"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[Service]" in out and "[Install]" in out
    exec_line = next(line for line in out.splitlines() if line.startswith("ExecStart="))
    assert "-m waregone watch" in exec_line and str(tmp_path) in exec_line
    assert "--response suspend" in exec_line and "--no-canaries" in exec_line


def test_print_service_windows_xml(capsys, tmp_path):
    rc = cli.main(["watch", "--print-service", "--service-format", "windows", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0
    root = ET.fromstring(out.split("\n", 1)[1])  # skip the XML declaration line
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert root.find(".//t:LogonTrigger", ns) is not None
    assert "waregone" in root.find(".//t:Arguments", ns).text


def test_watch_needs_a_folder(capsys):
    assert cli.main(["watch"]) == 2


def test_watch_end_to_end_logs_events(tmp_path):
    pytest.importorskip("watchdog")
    pytest.importorskip("psutil")
    from waregone.scanner import EICAR

    watch = tmp_path / "w"
    watch.mkdir()
    home = tmp_path / "home"
    env = dict(os.environ, WAREGONE_HOME=str(home), PYTHONUNBUFFERED="1")
    proc = subprocess.Popen([sys.executable, "-m", "waregone", "watch", str(watch), "--no-canaries"],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    log = home / "events.log"
    try:
        time.sleep(1.5)  # start-up
        # The start-up time varies (slow on Windows runners): drop a new file each 2 s
        # until the watcher reports one.
        end = time.time() + 30
        n = 0
        while time.time() < end and not log.exists():
            if n * 2 <= 30 - (end - time.time()):
                (watch / f"x{n}.bin").write_bytes(EICAR)
                n += 1
            time.sleep(0.1)
    finally:
        if sys.platform == "win32":
            proc.terminate()                 # no SIGINT for a child on Windows
        else:
            proc.send_signal(signal.SIGINT)
        try:
            out, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
    assert log.exists(), f"events.log was not written:\n{out}"
    line = json.loads(log.read_text().splitlines()[0])
    assert line["kind"] == "malware" and line["action"] == "alerted"
    if sys.platform != "win32":
        assert proc.returncode == 0, out
