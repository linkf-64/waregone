# Waregone v0.2 – work areas and interfaces

Four work areas are built at the same time, each on its own branch. This file is the
contract between them. Do not change a signature in this file without a note in your
final report.

## Global rules (all areas)

- Python >= 3.10. No backslashes inside f-string `{...}` expressions.
- Waregone never executes the files it inspects. Static analysis only.
- Tests: pytest, offline, no real malware. Use EICAR (`waregone.scanner.EICAR`) and
  synthetic samples built at runtime. Any network feature is opt-in and mocked in tests.
- Optional dependencies are imported lazily or guarded (`try: import x except ImportError`).
  The core (`pip install -e .` with no extras) must still import and run.
- Destructive actions (delete, kill process, overwrite) are never the default. They need
  an explicit flag or a user confirmation in the GUI.
- Recovery never modifies the encrypted originals. Output always goes to a separate folder.
- Do not invent facts about ransomware families or decryptors. If you are not sure, say
  "check No More Ransom" (`waregone.ransomware.NO_MORE_RANSOM`).
- CLI: add commands only as `waregone/commands/<area>.py` with `register(subparsers)`
  (see `waregone/commands/__init__.py`). Do not edit `waregone/cli.py`, except: the detect
  area may change `cmd_scan`, `cmd_unpack` and their argument parsers.
- `pyproject.toml`: the extras `detect`, `realtime`, `recovery`, `gui` already exist. Edit
  only the line of your own extra.
- Docs: write `docs/<area>.md` in ASD-STE100 Simplified Technical English. Do not edit
  README.md (it is merged at the end).
- Tests go in `tests/test_<area>_*.py`. All existing tests must still pass.

## File ownership

| Area | Owns (create/edit) | May read |
|---|---|---|
| detect | `waregone/scanner.py`, `waregone/unpack.py`, `waregone/util.py`, `waregone/detect/`, `waregone/signatures/`, `waregone/commands/detect.py` | all |
| realtime | `waregone/realtime/`, `waregone/commands/realtime.py` | all |
| recovery | `waregone/ransomware.py`, `waregone/recovery/`, `waregone/commands/recovery.py` | all |
| gui | `waregone/gui/`, `waregone/commands/gui.py` | all |

`waregone/quarantine.py` is frozen. `waregone/cli.py` is frozen except the detect exception above.

## Existing API (stable, phase 0)

```python
from waregone.scanner import Scanner, Finding, EICAR
sc = Scanner(hash_db=..., rules_dir=..., threshold=50)
sc.scan_file(path: Path) -> Finding
sc.scan(root: Path, exclude: tuple[Path, ...] = ()) -> Iterator[Finding]  # FileNotFoundError if root missing
# Finding: path: str, sha256: str, score: int, verdict: "clean"|"suspicious"|"malicious"|"error",
#          reasons: list[str], .to_dict()

from waregone.quarantine import Quarantine, DEFAULT_VAULT
q = Quarantine(vault); q.add(path, reasons, sha256) -> qid; q.list() -> Iterator[dict]
q.restore(qid, dest=None) -> Path; q.delete(qid); q.exists(qid) -> bool

from waregone import ransomware
ransomware.identify(root) -> dict   # keys: candidates[{family,score,decryptor}], ransom_notes,
                                    #       top_extensions, errors, next_steps
ransomware.recover_xor_key(original: bytes, encrypted: bytes) -> bytes | None
ransomware.decrypt_folder(key, enc_dir, out_dir, appended_ext=None) -> list[dict]
```

## New API: detect

`Scanner` and `Finding` keep their current signatures (new keyword arguments with defaults
are allowed). New:

```python
from waregone.detect.updates import update_signatures
update_signatures(dest: Path | None = None, sources: list[str] | None = None,
                  progress: Callable[[str], None] | None = None) -> dict  # {"rules": n, "hashes": n, "errors": [...]}
```

## New API: realtime

```python
from waregone.realtime import Monitor, Event
@dataclass
class Event:
    kind: str        # "malware" | "mass_encryption" | "canary_touched" | "error" | "info"
    path: str
    detail: str
    time: float      # time.time()
    pid: int | None = None
    process: str | None = None
    action: str = "alerted"   # "alerted" | "quarantined" | "process_suspended" | "process_killed"

m = Monitor(paths: list[Path], on_event: Callable[[Event], None],
            scanner: Scanner | None = None, canaries: bool = True,
            response: str = "alert",          # "alert" | "suspend" | "kill"
            quarantine: Quarantine | None = None)
m.start() -> None      # non-blocking, background thread(s)
m.stop() -> None       # removes canary files it created
m.running -> bool
```
`on_event` can be called from a background thread. The GUI must marshal to the Qt thread.

## New API: recovery

```python
from waregone.recovery import plan, RecoveryPlan
plan(enc_dir: Path) -> RecoveryPlan
# RecoveryPlan dataclass: family_candidates: list[dict] (from ransomware.identify),
#   snapshots: list[Snapshot], salvageable: list[str], breakable: bool | None,
#   decryptors: list[DecryptorInfo], steps: list[str], .to_dict()

from waregone.recovery.snapshots import list_snapshots, restore_from_snapshot, Snapshot
list_snapshots(path: Path) -> list[Snapshot]   # Snapshot: id, source ("vss"|"btrfs"|"zfs"|"lvm"|"timeshift"|"snapper"), created: str, root: str
restore_from_snapshot(snap: Snapshot, rel_path: Path, out_dir: Path) -> list[Path]

from waregone.recovery.salvage import salvage_file, SalvageResult
salvage_file(enc: Path, out_dir: Path) -> SalvageResult   # recovered_bytes, total_bytes, output, method, notes

from waregone.recovery.breakers import try_all, BreakResult
try_all(original: bytes, encrypted: bytes) -> BreakResult | None   # BreakResult: method, key: bytes, params: dict
# and BreakResult.decrypt(data: bytes) -> bytes

from waregone.recovery.decryptors import recommend, DecryptorInfo
recommend(family: str) -> list[DecryptorInfo]   # name, vendor, url, notes
```

## New API: gui

```python
from waregone.gui import run
run(argv: list[str] | None = None) -> int     # `waregone gui` command
```
The GUI uses only the public APIs above. While other areas are not merged, the GUI must
degrade cleanly: wrap `from waregone.realtime import ...` and `from waregone.recovery import ...`
in try/except ImportError and show "not available" for that tab.

## New API: system (v0.3)

```python
from waregone.system import run_checks, SystemReport, SystemFinding
run_checks(kernel=True, processes=True, ports=False, probe=False,
           probe_seconds=5.0, probe_cycles=2, progress=None) -> SystemReport
# SystemReport: findings, notes, checks_run, elevated, .flagged, .to_dict()
# SystemFinding: category ("kernel"|"masquerade"|"anti_monitor"), severity ("info"|"suspicious"|"malicious"),
#                title, detail, pid, path, score, evidence

from waregone.system.masquerade import file_hits, check_processes, ProcInfo   # static / live
from waregone.system.antimonitor import static_hits, probe                    # static / live decoy test
```
The scanner calls `masquerade.file_hits` and `antimonitor.static_hits` for every file, and loads
`vulnerable_drivers.txt` (LOLDrivers, from `waregone update`).

---

# v0.4 work areas (kernel sensor, window evasion, Windows readiness)

The global rules at the top of this file still apply (Python >= 3.10, offline tests, no real
malware, guarded optional imports, no destructive defaults, ASD-STE100 docs, no README edits,
no sudo, commit messages end with the Co-Authored-By line).

## Sensor API (phase 0, frozen: waregone/sensor/{__init__,base,events,analysis}.py, commands/sensor.py)

```python
from waregone.sensor import open_sensor, available_backends, KernelSensor, SensorEvent, SensorUnavailable
class KernelSensor:                          # waregone/sensor/base.py
    name: str
    @classmethod
    def available(cls) -> tuple[bool, str]   # fast; no root -> (False, "needs root") etc.
    def __init__(self, **options)
    def start(self, on_event) -> None        # runs self._run(emit) in a daemon thread
    def stop(self, timeout=10.0) -> None     # sets self._stop, calls self._shutdown(), joins
    running: bool
    # subclasses implement: available(), _run(emit), _shutdown()
SensorEvent(kind, pid, ppid, name, path, detail, severity, time, uid, cmdline, evidence, source)
# raw kinds a backend emits: process_start (pid, ppid, name, path=exe, cmdline, uid), process_exit,
#   module_load / module_unload (name = module name), driver_load (name, path), image_load,
#   memfd_create, ptrace (evidence: target pid, request), bpf_load (evidence: prog type/name),
#   kill (evidence: target, signal), setuid, file_open, info, error
```
Backends are loaded by name in `waregone/sensor/__init__.py`:
- Linux:   `waregone.sensor.linux_ebpf.BpftraceSensor`, `BccSensor`
- Windows: `waregone.sensor.windows_etw.EtwSensor`, `SysmonSensor`

`analysis.Analyzer` adds findings (suspicious_exec, memfd_exec, hidden_process, hidden_module,
rootkit_behavior) from raw events. Backends may emit their own findings too (for example
rootkit_behavior for a ptrace into a system process, or a kill of a security tool).

## Ownership (v0.4)

| Area | Owns (create/edit) |
|---|---|
| sensor-linux | `waregone/sensor/linux_ebpf.py`, `waregone/sensor/bpf/` (bpftrace/bcc programs), `tests/test_sensor_linux_*.py`, `docs/sensor-linux.md` |
| sensor-windows | `waregone/sensor/windows_etw.py` (+ helper modules `waregone/sensor/windows_*.py`), `tests/test_sensor_windows_*.py`, `docs/sensor-windows.md` |
| window-evasion | `waregone/system/antimonitor.py`, `waregone/system/names.py`, new `waregone/system/decoywin.py`, `tests/test_system_window_*.py`, the anti-monitoring section of `docs/system.md` |
| windows-ready | Windows code paths in `waregone/realtime/`, `waregone/recovery/snapshots.py`, `waregone/system/kernel_windows.py`, `waregone/system/masquerade.py` (Windows parts only), `waregone/gui/` (tray, paths), `waregone/detect/clamav.py`; new `waregone/commands/selftest.py`, `scripts/windows-selftest.ps1`, `docs/windows-testing.md`, `tests/test_windows_*.py` |

Do not rename existing functions (other modules import them; for example, analysis.py uses
`masquerade._linux_proc` and `masquerade._windows_proc`). Phase-0 sensor files and
`pyproject.toml` are frozen: report any needed change in your final report instead.
