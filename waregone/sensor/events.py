"""Event type shared by all kernel sensor backends."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

# Raw events (from a backend) and findings (from analysis.Analyzer or a backend's own checks).
KINDS = {
    # raw
    "process_start", "process_exit", "module_load", "module_unload", "driver_load", "image_load",
    "memfd_create", "ptrace", "bpf_load", "kill", "setuid", "file_open",
    # findings
    "suspicious_exec", "hidden_process", "hidden_module", "memfd_exec", "rootkit_behavior",
    # status
    "info", "error",
}


class SensorUnavailable(RuntimeError):
    """No kernel sensor backend can run here (missing tool, no root/Administrator ...)."""


@dataclass
class SensorEvent:
    kind: str                         # one of KINDS
    pid: int | None = None
    ppid: int | None = None
    name: str = ""                    # process name (comm / image file name)
    path: str = ""                    # executable, module or driver path
    detail: str = ""
    severity: str = "info"            # "info" | "suspicious" | "malicious"
    time: float = field(default_factory=time.time)
    uid: int | None = None
    cmdline: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    source: str = ""                  # backend name, e.g. "bpftrace", "etw", "analysis"

    def to_dict(self) -> dict:
        return asdict(self)
