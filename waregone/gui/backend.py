"""Guarded access to optional Waregone areas (realtime, recovery, signature updates).

Each function imports at call time, so a module that is missing returns ``None``.
"""
from __future__ import annotations

import importlib
from types import SimpleNamespace
from typing import Any, Callable


def realtime() -> SimpleNamespace | None:
    """Return ``SimpleNamespace(Monitor=...)`` or None if ``waregone.realtime`` is missing."""
    try:
        mod = importlib.import_module("waregone.realtime")
        return SimpleNamespace(Monitor=getattr(mod, "Monitor"))
    except (ImportError, AttributeError):
        return None


def _optional(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def recovery() -> SimpleNamespace | None:
    """Return the recovery API or None.

    Fields: ``plan`` and the optional modules ``snapshots``, ``salvage``, ``breakers``,
    ``decryptors`` (each None if it cannot be imported).
    """
    try:
        mod = importlib.import_module("waregone.recovery")
        plan = getattr(mod, "plan")
    except (ImportError, AttributeError):
        return None
    return SimpleNamespace(
        plan=plan,
        snapshots=_optional("waregone.recovery.snapshots"),
        salvage=_optional("waregone.recovery.salvage"),
        breakers=_optional("waregone.recovery.breakers"),
        decryptors=_optional("waregone.recovery.decryptors"),
    )


def update_signatures() -> Callable[..., dict] | None:
    """Return ``update_signatures`` from ``waregone.detect.updates`` or None."""
    mod = _optional("waregone.detect.updates")
    return getattr(mod, "update_signatures", None) if mod else None
