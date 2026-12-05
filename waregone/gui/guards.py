"""Pure helper checks (no Qt) for the GUI."""
from __future__ import annotations

from pathlib import Path


def _resolve(p: Path) -> Path:
    try:
        return Path(p).expanduser().resolve()
    except OSError:
        return Path(p).expanduser().absolute()


def validate_output_dir(encrypted_dir: Path | str, output_dir: Path | str) -> str | None:
    """Return an error text if ``output_dir`` is not safe for recovery output, else None.

    Recovery must never touch the encrypted originals. The output folder must be
    different from the encrypted folder, must not be inside it and must not contain it.
    """
    if not str(output_dir).strip():
        return "Choose an output folder."
    if not str(encrypted_dir).strip():
        return "Choose the encrypted folder first."
    enc, out = _resolve(Path(encrypted_dir)), _resolve(Path(output_dir))
    if enc == out:
        return "The output folder is the encrypted folder. Choose a different folder."
    if enc in out.parents:
        return "The output folder is inside the encrypted folder. Choose a folder outside it."
    if out in enc.parents:
        return "The output folder contains the encrypted folder. Choose a separate folder."
    if out.exists() and not out.is_dir():
        return "The output path is a file. Choose a folder."
    return None


def is_web_url(url: str) -> bool:
    """True only for http(s) URLs. The GUI opens no other scheme."""
    return str(url).lower().startswith(("http://", "https://"))
