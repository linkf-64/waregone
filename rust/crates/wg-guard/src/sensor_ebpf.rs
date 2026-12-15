//! The eBPF loader (cargo feature `ebpf`, Linux only).
//!
//! It loads the object that `scripts/build-ebpf.sh` builds, attaches the tracepoints, and
//! reads the ring buffer in a thread. It only observes: the programs never change a
//! syscall. Needs root or CAP_BPF + CAP_PERFMON. Any failure is returned as text, and the
//! guard then keeps the user-space monitor.

use crate::sensor::{SensorEvent, SensorHandle};
use aya::maps::{Array, MapData, RingBuf};
use aya::programs::TracePoint;
use aya::{include_bytes_aligned, Ebpf};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use wg_sensor_common::{CONFIG_MAP, DROPS_MAP, EVENTS_MAP};

/// The object built by `scripts/build-ebpf.sh` (path set by build.rs).
static OBJECT: &[u8] = include_bytes_aligned!(env!("WG_SENSOR_BPF_OBJECT"));

/// (program name in the object, tracepoint name, needed)
const HOOKS: &[(&str, &str, bool)] = &[
    ("wg_sys_enter_openat", "sys_enter_openat", true),
    ("wg_sys_enter_open", "sys_enter_open", false), // not on aarch64
    ("wg_sys_enter_renameat2", "sys_enter_renameat2", false),
    ("wg_sys_enter_renameat", "sys_enter_renameat", false),
    ("wg_sys_enter_rename", "sys_enter_rename", false), // not on aarch64
    ("wg_sys_enter_unlinkat", "sys_enter_unlinkat", false),
    ("wg_sys_enter_unlink", "sys_enter_unlink", false), // not on aarch64
];

/// Capacity of the channel between the reader thread and the guard.
const CHANNEL_SIZE: usize = 65_536;

fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

fn raise_memlock() {
    // Old kernels (before 5.11) count eBPF memory against RLIMIT_MEMLOCK.
    let lim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: plain syscall with a valid pointer; a failure is harmless.
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim);
    }
}

fn permission_hint(text: &str) -> String {
    if text.contains("Operation not permitted") || text.contains("EPERM") || text.contains("EACCES")
    {
        format!("{text} (the sensor needs root, or CAP_BPF and CAP_PERFMON)")
    } else {
        text.to_string()
    }
}

struct Reader {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join(); // the thread drops the eBPF object: the programs are detached
        }
    }
}

pub fn start() -> Result<SensorHandle, String> {
    raise_memlock();
    let mut bpf = Ebpf::load(OBJECT)
        .map_err(|e| permission_hint(&format!("cannot load the eBPF object: {}", chain(&e))))?;

    // Do not report our own file actions.
    {
        let map = bpf
            .map_mut(CONFIG_MAP)
            .ok_or_else(|| format!("the eBPF object has no map {CONFIG_MAP}"))?;
        let mut cfg: Array<&mut MapData, u32> =
            Array::try_from(map).map_err(|e| format!("map {CONFIG_MAP}: {}", chain(&e)))?;
        cfg.set(0, &std::process::id(), 0)
            .map_err(|e| format!("map {CONFIG_MAP}: {}", chain(&e)))?;
    }

    let mut active = Vec::new();
    let mut missing = Vec::new();
    for (prog, tp, needed) in HOOKS {
        let result = (|| -> Result<(), String> {
            let p: &mut TracePoint = bpf
                .program_mut(prog)
                .ok_or_else(|| format!("no program {prog} in the object"))?
                .try_into()
                .map_err(|e| chain(&e))?;
            p.load().map_err(|e| chain(&e))?;
            p.attach("syscalls", tp).map_err(|e| chain(&e))?;
            Ok(())
        })();
        match result {
            Ok(()) => active.push(*tp),
            Err(e) if *needed => {
                return Err(permission_hint(&format!("cannot attach {tp}: {e}")));
            }
            Err(e) => missing.push(format!("{tp} ({e})")),
        }
    }

    let map = bpf
        .take_map(EVENTS_MAP)
        .ok_or_else(|| format!("the eBPF object has no map {EVENTS_MAP}"))?;
    let mut ring =
        RingBuf::try_from(map).map_err(|e| format!("map {EVENTS_MAP}: {}", chain(&e)))?;

    let mut summary = format!("hooks: {}", active.join(", "));
    if !missing.is_empty() {
        summary.push_str(&format!("; not available: {}", missing.join(", ")));
    }

    let (tx, rx) = mpsc::sync_channel::<SensorEvent>(CHANNEL_SIZE);
    let dropped = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (stop2, dropped2) = (stop.clone(), dropped.clone());
    let thread = std::thread::Builder::new()
        .name("wg-sensor".into())
        .spawn(move || {
            let fd = ring.as_raw_fd();
            let mut last_drops = 0u64;
            let mut last_check = std::time::Instant::now();
            while !stop2.load(Ordering::SeqCst) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid pollfd; a timeout of 200 ms lets us see the stop flag.
                unsafe {
                    libc::poll(&mut pfd, 1, 200);
                }
                while let Some(item) = ring.next() {
                    if let Some(ev) = SensorEvent::from_raw(&item) {
                        if tx.try_send(ev).is_err() {
                            dropped2.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if last_check.elapsed().as_secs() >= 1 {
                    last_check = std::time::Instant::now();
                    if let Some(m) = bpf.map(DROPS_MAP) {
                        if let Ok(a) = Array::<_, u64>::try_from(m) {
                            if let Ok(n) = a.get(&0, 0) {
                                if n > last_drops {
                                    dropped2.fetch_add(n - last_drops, Ordering::Relaxed);
                                    last_drops = n;
                                }
                            }
                        }
                    }
                }
            }
            drop(bpf);
        })
        .map_err(|e| format!("cannot start the sensor thread: {e}"))?;

    Ok(SensorHandle::new(
        rx,
        dropped,
        summary,
        Box::new(Reader {
            stop,
            thread: Some(thread),
        }),
    ))
}
