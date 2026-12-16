"""Break weak ransomware crypto from one original + encrypted pair.

This works only when the malware used weak or misused crypto. It cannot break correct
AES, RSA, ChaCha or Curve25519 encryption. For such data every test here fails and
`try_all` returns None. That result is the honest answer.

Methods that `try_all` can confirm from one pair:

* ``xor_single``     - every byte XOR the same byte
* ``xor_repeating``  - XOR with a short repeating key
* ``byte_add``       - every byte plus a constant (``byte_sub`` is the same with a minus)
* ``rotate``         - every byte rotated left by 1 to 7 bits
* ``xor_increment``  - XOR with a key byte that changes by a fixed step per position
* ``header_only``    - only the first N bytes changed (the rest is the original)

A method can also have ``header_len`` in ``params``. Then the method applies to the
first ``header_len`` bytes only.

Keystream reuse (the same RC4/AES-CTR/ChaCha keystream for every file) cannot be proven
from one pair: ``original XOR encrypted`` is always *some* byte string. `try_all` returns
it only when you give more pairs (``others=``) that agree. Without more pairs, use
`keystream_candidate` and check each output by file magic (`decrypt_files` does this).
A reused keystream decrypts a file only up to the keystream length (the length of the
original that made it). Bytes after that point stay encrypted.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from ..util import iter_files
from ._common import verify_magic

MIN_BYTES = 16          # below this a "match" is too easy to get by chance
MAX_PERIOD = 4096       # longest repeating XOR key we look for
VERIFY_CAP = 1 << 20    # per-byte Python checks look at the first 1 MiB only


def _xor(a: bytes, b: bytes) -> bytes:
    n = min(len(a), len(b))
    if n == 0:
        return b""
    return (int.from_bytes(a[:n], "big") ^ int.from_bytes(b[:n], "big")).to_bytes(n, "big")


def _tile(key: bytes, n: int) -> bytes:
    return (key * (n // len(key) + 1))[:n]


def _rol_table(r: int) -> bytes:
    return bytes(((x << r) | (x >> (8 - r))) & 0xFF for x in range(256))


def _inc_stream(k0: int, step: int, n: int, start: int = 0) -> bytes:
    return bytes((k0 + step * (start + i)) & 0xFF for i in range(n))


@dataclass
class BreakResult:
    """A confirmed (or, for keystream candidates, unconfirmed) way to undo the encryption."""

    method: str
    key: bytes
    params: dict = field(default_factory=dict)
    note: str = ""

    @property
    def verified(self) -> bool:
        """False only for a keystream guess that no second pair has confirmed."""
        return bool(self.params.get("verified", True))

    @property
    def max_length(self) -> int | None:
        """Longest file this result can decrypt in full, or None if there is no limit."""
        if self.method == "keystream_reuse":
            return len(self.key)
        return None

    def decrypt(self, data: bytes) -> bytes:
        """Apply the method to `data`.

        For ``keystream_reuse`` the output is cut to the keystream length: the rest of
        the file cannot be decrypted. Check `max_length` and the size of `data`.
        """
        hl = self.params.get("header_len")
        if hl is not None and self.method != "header_only":
            return self._apply(data[:hl]) + data[hl:]
        return self._apply(data)

    def _apply(self, data: bytes) -> bytes:
        m = self.method
        n = len(data)
        if m in ("xor_single", "xor_repeating"):
            return _xor(data, _tile(self.key, n))
        if m == "byte_add":
            k = self.params["delta"]
            return data.translate(bytes((x - k) & 0xFF for x in range(256)))
        if m == "rotate":
            r = self.params["bits"]
            return data.translate(_rol_table(8 - r))
        if m == "xor_increment":
            return _xor(data, _inc_stream(self.params["k0"], self.params["step"], n))
        if m == "header_only":
            hl = self.params["header_len"]
            return _xor(data[:hl], self.key[:hl]) + data[hl:]
        if m == "keystream_reuse":
            return _xor(data, self.key)
        raise ValueError(f"unknown method: {m}")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["key"] = self.key.hex()
        d["verified"] = self.verified
        return d


def _simple(o: bytes, e: bytes) -> BreakResult | None:
    """Try the whole-file weak methods on equal-length byte strings."""
    n = min(len(o), len(e))
    if n < MIN_BYTES:
        return None
    o, e = o[:n], e[:n]
    stream = _xor(o, e)
    # 1. single-byte XOR
    if len(set(stream)) == 1:
        return BreakResult("xor_single", stream[:1], note="Every byte is XOR with the same byte.")
    # 3. constant add / sub
    k = (e[0] - o[0]) & 0xFF
    if o.translate(bytes((x + k) & 0xFF for x in range(256))) == e:
        if k > 128:
            return BreakResult("byte_add", bytes([k]), {"delta": k, "sub": 256 - k},
                               note=f"Every byte has {256 - k} subtracted (mod 256).")
        return BreakResult("byte_add", bytes([k]), {"delta": k},
                           note=f"Every byte has {k} added (mod 256).")
    # 4. bit rotation
    for r in range(1, 8):
        if o.translate(_rol_table(r)) == e:
            return BreakResult("rotate", bytes([r]), {"bits": r},
                               note=f"Every byte is rotated left by {r} bits.")
    # 4b. XOR with a per-position incrementing key byte
    if n >= 3:
        step = (stream[1] - stream[0]) & 0xFF
        m = min(n, VERIFY_CAP)
        if stream[:m] == _inc_stream(stream[0], step, m):
            return BreakResult("xor_increment", bytes([stream[0], step]),
                               {"k0": stream[0], "step": step},
                               note=f"XOR with a key byte that starts at {stream[0]} and "
                                    f"changes by {step} for each position.")
    # 2. repeating-key XOR (shortest period that fits the whole stream)
    for p in range(2, min(MAX_PERIOD, n // 2) + 1):
        if stream[p:] == stream[: n - p]:
            return BreakResult("xor_repeating", stream[:p],
                               note=f"XOR with a repeating {p}-byte key.")
    return None


def keystream_candidate(original: bytes, encrypted: bytes) -> BreakResult | None:
    """Return ``original XOR encrypted`` as an UNCONFIRMED reusable keystream.

    Use it only with a file-magic check on every output. If each file has its own key
    (the normal case for real ransomware), the outputs are garbage and the magic check
    rejects them.
    """
    n = min(len(original), len(encrypted))
    if n < MIN_BYTES:
        return None
    ks = _xor(original, encrypted)
    return BreakResult(
        "keystream_reuse", ks, {"verified": False, "keystream_length": n},
        note=f"Unconfirmed. If every file used the same keystream, this decrypts the first "
             f"{n} bytes of each file. Bytes after that stay encrypted.")


def try_all(original: bytes, encrypted: bytes,
            others: Iterable[tuple[bytes, bytes]] | None = None) -> BreakResult | None:
    """Detect a weak scheme from one (original, encrypted) pair.

    Returns a `BreakResult`, or None when the data looks like strong encryption (or the
    pair is too short to say). ``others`` are more (original, encrypted) pairs; if all of
    them show the same keystream, a confirmed ``keystream_reuse`` result is returned.
    """
    n = min(len(original), len(encrypted))
    if n < MIN_BYTES:
        return None
    o, e = original[:n], encrypted[:n]
    stream = _xor(o, e)
    stripped = stream.rstrip(b"\x00")
    if not stripped:
        return None  # nothing changed: not encrypted (or the wrong pair)
    changed = len(stripped)

    # Header-only: the tail equals the original.
    if changed <= n // 2 and n - changed >= MIN_BYTES:
        head = _simple(o[:changed], e[:changed])
        if head is not None:
            head.params["header_len"] = changed
            head.note += f" Only the first {changed} bytes were changed."
            return head
        return BreakResult(
            "header_only", stream[:changed],
            {"header_len": changed, "verified": False},
            note=f"Only the first {changed} bytes were changed; the rest is intact. "
                 "The head is recoverable only if every file used the same keystream. "
                 "Otherwise use 'recover salvage' on the intact part.")

    whole = _simple(o, e)
    if whole is not None:
        return whole

    # Keystream reuse: needs a second pair to be a confirmed result.
    extra = list(others or [])
    if extra:
        agreed = 0
        for o2, e2 in extra:
            m = min(len(o2), len(e2), n)
            if m < MIN_BYTES or _xor(o2, e2)[:m] != stream[:m]:
                return None
            agreed += 1
        return BreakResult(
            "keystream_reuse", stream, {"verified": True, "confirmed_by": agreed,
                                        "keystream_length": n},
            note=f"{agreed} more pair(s) show the same keystream. It decrypts the first "
                 f"{n} bytes of other files. Bytes after that stay encrypted.")
    return None


def decrypt_files(result: BreakResult, enc_dir: Path, out_dir: Path,
                  appended_ext: str | None = None, *,
                  cancelled: Callable[[], bool] = lambda: False) -> list[dict]:
    """Decrypt files under `enc_dir` into `out_dir` and check each output by file magic.

    Status per file:
      ``ok``          output matches the file type implied by the name
      ``unverified``  type unknown; written only for confirmed methods
      ``partial``     keystream was shorter than the file; output is cut (written as .partial)
      ``mismatch``    output does not match the type; nothing written
      ``skipped``     unconfirmed method and no magic to check; nothing written
    The encrypted files are never changed.
    """
    from ..ransomware import original_name

    enc_dir, out_dir = Path(enc_dir), Path(out_dir)
    if out_dir.resolve() == enc_dir.resolve():
        raise ValueError("The output folder must not be the encrypted folder.")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_res = out_dir.resolve()
    results: list[dict] = []
    for p in iter_files(enc_dir):
        if cancelled():
            break
        if out_res in p.resolve().parents:
            continue
        if appended_ext and not p.name.lower().endswith(appended_ext.lower()):
            continue
        name = original_name(p, appended_ext)
        rel = p.relative_to(enc_dir).parent if enc_dir.is_dir() else Path()
        dest = out_dir / rel / name
        try:
            data = p.read_bytes()
            plain = result.decrypt(data)
            limit = result.max_length
            truncated = limit is not None and len(data) > limit
            ok = verify_magic(name, plain)
            if ok is False:
                status = "mismatch"
            elif ok is None and not result.verified:
                status = "skipped"
            elif truncated:
                status = "partial"
                dest = dest.with_name(dest.name + ".partial")
            else:
                status = "ok" if ok else "unverified"
            if status in ("ok", "unverified", "partial"):
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(plain)
        except OSError as exc:
            results.append({"file": str(p), "output": None, "status": "error", "error": str(exc)})
            continue
        results.append({"file": str(p),
                        "output": str(dest) if status in ("ok", "unverified", "partial") else None,
                        "status": status})
    return results
