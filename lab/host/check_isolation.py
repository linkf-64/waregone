#!/usr/bin/env python3
"""Check that a libvirt VM definition is isolated enough for malware tests.

Run with:  python -I lab/host/check_isolation.py --vm NAME
       or: python -I lab/host/check_isolation.py --xml vm.xml --snapshots clean

The script only reads. It calls `virsh dumpxml` and `virsh snapshot-list`, nothing else.
It exits 0 when every check passes. It exits 1 and prints a loud message when one check
fails. It exits 2 on a usage or read error. A read error is never a pass.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import xml.etree.ElementTree as ET

# Elements that give the guest a path to the host or to a network.
FORBIDDEN = {
    "interface": "network interface (the VM must have no NIC)",
    "filesystem": "shared folder (virtiofs/9p)",
    "hostdev": "host device passthrough",
    "redirdev": "USB redirection",
    "smartcard": "smartcard passthrough",
    "vsock": "vsock channel to the host",
    "channel": "host-guest channel (clipboard, guest agent, file transfer)",
    "tpm": "TPM device (not needed, may use host state)",
    "rng": "host random number device (not needed; remove it)",
    "serial": "serial port (host-guest path)",
    "parallel": "parallel port (host-guest path)",
    "console": "console device (host-guest path)",
}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def check_xml(xml_text: str, system: str = "sda", results: str = "sdb") -> list[str]:
    """Return a list of failure texts. An empty list means the definition passes."""
    problems: list[str] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return [f"the VM XML cannot be parsed: {e}"]
    if _local(root.tag) != "domain":
        return ["the XML is not a libvirt <domain>"]

    # qemu:commandline can add any device, for example a NIC.
    for el in root.iter():
        if _local(el.tag) in ("commandline", "arg", "env") and "}" in el.tag:
            problems.append("qemu:commandline passthrough found (can add a NIC or a share)")
            break

    devices = root.find("devices")
    if devices is None:
        return problems + ["the VM has no <devices> element"]

    for child in devices:
        name = _local(child.tag)
        if name in FORBIDDEN:
            problems.append(f"<{name}> found: {FORBIDDEN[name]}")
        elif name == "graphics":
            problems += _check_graphics(child)
        elif name == "disk":
            problems += _check_disk(child, system, results)
        elif name == "sound" or name == "audio":
            problems.append(f"<{name}> found: audio can use host channels (remove it)")
        elif name == "input" and child.get("type") == "passthrough":
            problems.append("<input type='passthrough'> found")
    # Also catch forbidden elements nested in unexpected places.
    for el in devices.iter():
        n = _local(el.tag)
        if n in ("interface", "filesystem") and el not in list(devices):
            problems.append(f"<{n}> found in a nested element")

    seen_disks = [d for d in devices.findall("disk")]
    if not any(_target(d) == system for d in seen_disks):
        problems.append(f"no system disk with target '{system}' (use --system to name it)")
    return problems


def _target(disk: ET.Element) -> str:
    t = disk.find("target")
    return t.get("dev", "") if t is not None else ""


def _check_graphics(g: ET.Element) -> list[str]:
    p: list[str] = []
    kind = g.get("type", "")
    if kind in ("vnc", "spice"):
        for lst in g.findall("listen"):
            addr = lst.get("address", "")
            if lst.get("type") == "address" and addr not in ("127.0.0.1", "::1"):
                p.append(f"<graphics> listens on {addr!r}, not on localhost")
        if g.get("listen") not in (None, "127.0.0.1", "::1"):
            p.append(f"<graphics listen={g.get('listen')!r}> is not localhost")
    if kind == "spice":
        clip = g.find("clipboard")
        if clip is None or clip.get("copypaste") != "no":
            p.append("SPICE clipboard is not disabled (<clipboard copypaste='no'/>)")
        ft = g.find("filetransfer")
        if ft is None or ft.get("enable") != "no":
            p.append("SPICE file transfer is not disabled (<filetransfer enable='no'/>)")
    elif kind not in ("vnc", "none", "sdl", "dbus", "egl-headless"):
        p.append(f"<graphics type={kind!r}> is not known to be safe")
    if kind == "dbus":
        p.append("<graphics type='dbus'> can carry clipboard data; use vnc")
    return p


def _check_disk(d: ET.Element, system: str, results: str) -> list[str]:
    p: list[str] = []
    tgt = _target(d)
    dtype = d.get("type", "")
    device = d.get("device", "disk")
    if dtype in ("network", "volume", "nvme", "vhostuser"):
        p.append(f"disk '{tgt}' has type {dtype!r}: only local files are allowed")
    if device == "lun" or d.get("sgio"):
        p.append(f"disk '{tgt}' is a raw device passthrough")
    if d.find("shareable") is not None:
        p.append(f"disk '{tgt}' is shareable")
    readonly = d.find("readonly") is not None
    if tgt in (system, results):
        if tgt == results and readonly:
            p.append(f"results disk '{tgt}' is read-only: the guest cannot write results")
        return p
    # Every other disk (sample ISO, tools) must be read-only. Writable = a two-way path.
    if not readonly and device != "cdrom":
        p.append(f"disk '{tgt}' is writable and is not the system or results disk")
    if device == "cdrom" and not readonly:
        # libvirt treats cdrom as read-only by default, but be strict.
        p.append(f"cdrom '{tgt}' has no explicit <readonly/>")
    return p


def check_snapshots(names: list[str], required: str) -> list[str]:
    if required not in names:
        have = ", ".join(names) if names else "none"
        return [f"no clean snapshot named {required!r} (found: {have})"]
    return []


def _virsh(args: list[str], connect: str) -> str:
    cmd = ["virsh", "--connect", connect, *args]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SystemExit(f"error: cannot run {' '.join(cmd)}: {e}")
    if r.returncode != 0:
        raise SystemExit(f"error: {' '.join(cmd)} failed: {r.stderr.strip()}")
    return r.stdout


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--vm", help="libvirt domain name")
    src.add_argument("--xml", help="read the domain XML from this file (test mode)")
    ap.add_argument("--connect", default="qemu:///system", help="libvirt URI (default %(default)s)")
    ap.add_argument("--snapshot", default="clean", help="required snapshot name (default %(default)s)")
    ap.add_argument("--snapshots", help="comma list of snapshot names (test mode, with --xml)")
    ap.add_argument("--skip-snapshot", action="store_true", help="do not check for the clean snapshot")
    ap.add_argument("--system", default="sda", help="target dev of the system disk")
    ap.add_argument("--results", default="sdb", help="target dev of the results disk")
    a = ap.parse_args(argv)

    try:
        if a.vm:
            xmls = [_virsh(["dumpxml", "--inactive", a.vm], a.connect),
                    _virsh(["dumpxml", a.vm], a.connect)]
            snaps = [s for s in _virsh(["snapshot-list", "--name", a.vm], a.connect).split("\n") if s.strip()]
        else:
            with open(a.xml, encoding="utf-8") as f:
                xmls = [f.read()]
            if a.snapshots is None and not a.skip_snapshot:
                print("error: --xml needs --snapshots (use '' for none)", file=sys.stderr)
                return 2
            snaps = [s for s in (a.snapshots or "").split(",") if s]
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    problems: list[str] = []
    for x in xmls:
        for p in check_xml(x, a.system, a.results):
            if p not in problems:
                problems.append(p)
    if not a.skip_snapshot:
        problems += check_snapshots(snaps, a.snapshot)

    if problems:
        bar = "!" * 70
        print(bar, file=sys.stderr)
        print("ISOLATION CHECK FAILED. DO NOT RUN ANY SAMPLE IN THIS VM.", file=sys.stderr)
        print(bar, file=sys.stderr)
        for p in problems:
            print(f"  FAIL: {p}", file=sys.stderr)
        return 1
    print("isolation check passed: no NIC, no shared folder, no host channel, clean snapshot present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
