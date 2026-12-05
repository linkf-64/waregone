"""Builders for synthetic ELF/PE/ZIP samples. No real malware: only headers and strings.

This module has no tests. Other detect test files import it.
"""
import io
import os
import struct
import zipfile

import pytest


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Isolated WAREGONE_HOME (never touches ~/.waregone)."""
    h = tmp_path / "wg_home"
    h.mkdir()
    monkeypatch.setenv("WAREGONE_HOME", str(h))
    return h


# --- ELF --------------------------------------------------------------------------------

def build_elf(payload=b"", sections=(), etype=3, dynsyms=None, symtab=False):
    """Build a minimal ELF64 little-endian x86-64 file.

    sections: iterable of (name, bytes) PROGBITS sections.
    dynsyms: list of (name, defined: bool) for .dynsym (adds .dynstr).
    """
    secs = [("", 0, b"", 0, 0)]  # name, type, data, link, entsize
    for n, d in sections:
        secs.append((n, 1, d, 0, 0))
    if dynsyms is not None:
        dynstr = b"\0"
        ents = b"\0" * 24
        for name, defined in dynsyms:
            off = len(dynstr)
            dynstr += name.encode() + b"\0"
            ents += struct.pack("<IBBHQQ", off, 0x12, 0, 1 if defined else 0, 0x1000 if defined else 0, 0)
        secs.append((".dynstr", 3, dynstr, 0, 0))
        secs.append((".dynsym", 11, ents, len(secs) - 1, 24))
    if symtab:
        secs.append((".strtab", 3, b"\0", 0, 0))
        secs.append((".symtab", 2, b"\0" * 24, len(secs) - 1, 24))
    shstr = b"\0"
    name_off = []
    for n, *_ in secs:
        name_off.append(len(shstr) if n else 0)
        shstr += n.encode() + b"\0" if n else b""
    shstr_name = len(shstr)
    shstr += b".shstrtab\0"
    body = payload
    offsets = []
    for _, _, d, _, _ in secs:
        offsets.append(64 + len(body))
        body += d
    shstr_off = 64 + len(body)
    body += shstr
    shoff = 64 + len(body)
    sh = b""
    for (n, t, d, link, ent), no, off in zip(secs, name_off, offsets):
        sh += struct.pack("<IIQQQQIIQQ", no, t, 0, 0, off, len(d), link, 0, 1, ent)
    sh += struct.pack("<IIQQQQIIQQ", shstr_name, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", etype, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64,
                               len(secs) + 1, len(secs))
    return ehdr + body + sh


def build_elf_no_sections(payload=b""):
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    return ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0) + payload


# --- PE ---------------------------------------------------------------------------------

def build_pe(sections=((".text", 0x60000020, b"\x90" * 512),), imports=None, overlay=b"",
             security=None, tls_callback=False, resource_blob=None, dll=False):
    """Build a minimal PE32 file.

    sections: (name, characteristics, data). imports: {dll: [func, ...]} or None.
    security: bytes for the certificate table (placed in the overlay), or None.
    resource_blob: bytes stored as one RCDATA resource.
    """
    FA, SA = 0x200, 0x1000
    ImageBase = 0x400000

    def align(x, a):
        return (x + a - 1) // a * a

    sections = [list(s) for s in sections]
    extra = []   # data sections created for imports/resources/tls
    if imports:
        extra.append([".idata", 0xC0000040, b"", "idata"])
    if resource_blob is not None:
        extra.append([".rsrc", 0x40000040, b"", "rsrc"])
    if tls_callback:
        extra.append([".tls", 0xC0000040, b"", "tls"])
    all_secs = [s + [None] for s in sections] + extra
    n = len(all_secs)
    hdr_size = align(0x40 + 4 + 20 + 0xE0 + 40 * n + 0x40, FA)
    # first pass: assign RVAs
    rva = SA
    rvas = []
    for s in all_secs:
        rvas.append(rva)
        size = max(len(s[2]), 0x300 if s[3] else 0)
        rva += align(max(size, 1), SA)
    dirs = [(0, 0)] * 16
    for s, r in zip(all_secs, rvas):
        if s[3] == "idata":
            data = bytearray()
            nd = len(imports)
            desc_size = 20 * (nd + 1)
            thunks_off = desc_size
            blobs = []
            pos = desc_size
            descs = b""
            tail = b""
            tail_pos = desc_size
            # layout: descriptors | per dll: names, thunks, hint-names
            layout = b""
            for dll_name, funcs in imports.items():
                base = r + desc_size + len(layout)
                dn = dll_name.encode() + b"\0"
                hn_blob = b""
                thunk_count = len(funcs) + 1
                dn_off = len(dn)
                thunk_off = (dn_off + 3) & ~3
                hint_start = thunk_off + 4 * thunk_count
                hint_offs = []
                for fn in funcs:
                    hint_offs.append(hint_start + len(hn_blob))
                    e = b"\0\0" + fn.encode() + b"\0"
                    hn_blob += e + (b"\0" if len(e) % 2 else b"")
                thunks = b"".join(struct.pack("<I", base + o) for o in hint_offs) + b"\0\0\0\0"
                part = dn.ljust(thunk_off, b"\0") + thunks + hn_blob
                descs += struct.pack("<IIIII", base + thunk_off, 0, 0, base, base + thunk_off)
                layout += part
            descs += b"\0" * 20
            s[2] = descs + layout
            dirs[1] = (r, len(descs))
        elif s[3] == "rsrc":
            # type dir -> id dir -> lang dir -> data entry -> data
            t = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 10, 0x80000000 | 24)
            i = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 1, 0x80000000 | 48)
            lang = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 0, 72)
            entry = struct.pack("<IIII", r + 88, len(resource_blob), 0, 0)
            s[2] = t + i + lang + entry + resource_blob
            dirs[2] = (r, len(s[2]))
        elif s[3] == "tls":
            cb_va = ImageBase + r + 0x40
            tls = struct.pack("<IIIIII", ImageBase + r + 0x80, ImageBase + r + 0x84,
                              ImageBase + r + 0x88, cb_va, 0, 0)
            body = tls.ljust(0x40, b"\0") + struct.pack("<II", ImageBase + 0x1000, 0)
            s[2] = body
            dirs[9] = (r + 0, 24)
    # raw layout
    raw_off = hdr_size
    raws = []
    for s in all_secs:
        raws.append(raw_off)
        raw_off += align(len(s[2]), FA)
    image_size = rva
    sec_table = b""
    for s, r, ro in zip(all_secs, rvas, raws):
        sec_table += struct.pack("<8sIIIIIIHHI", s[0].encode().ljust(8, b"\0"), max(len(s[2]), 1), r,
                                 align(len(s[2]), FA), ro, 0, 0, 0, 0, s[1])
    sec_dir_off = 0
    overlay_off = raw_off
    sec_blob = b""
    if security is not None:
        sec_dir_off = overlay_off + len(overlay)
        sec_blob = security
    dd = list(dirs)
    dd[4] = (sec_dir_off, len(sec_blob)) if security is not None else (0, 0)
    dd_bytes = b"".join(struct.pack("<II", a, b) for a, b in dd)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, 0x200, 0, 0, rvas[0], 0x1000, 0x2000,
                      ImageBase, SA, FA, 6, 0, 0, 0, 6, 0, 0, image_size, hdr_size, 0, 3, 0,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    coff = struct.pack("<HHIIIHH", 0x14C, n, 0, 0, 0, 0xE0, 0x2102 if dll else 0x102)
    dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40)
    headers = (dos + b"PE\0\0" + coff + opt + dd_bytes + sec_table).ljust(hdr_size, b"\0")
    out = headers
    for s in all_secs:
        out += s[2].ljust(align(len(s[2]), FA), b"\0")
    return out + overlay + sec_blob


def random_bytes(n):
    return os.urandom(n)


def make_zip(members, compression=zipfile.ZIP_DEFLATED):
    """members: dict name -> bytes. Return zip bytes."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compression) as zf:
        for n, d in members.items():
            zf.writestr(n, d)
    return bio.getvalue()
