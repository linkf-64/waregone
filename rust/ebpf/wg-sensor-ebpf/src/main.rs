//! Waregone file sensor: eBPF program.
//!
//! It only observes. It uses syscall tracepoints and it never changes a syscall result.
//! For each file action it writes one `FileEvent` (with the real process id and name) into
//! a ring buffer. The user-space loader in `wg-guard` reads the ring buffer.
//!
//! Hooks (all `syscalls:sys_enter_*` tracepoints):
//!   open for write : openat, open (only when the flags can change the file)
//!   rename         : renameat2, renameat, rename
//!   delete         : unlinkat, unlink
//!
//! Argument offsets: a syscall tracepoint record has 8 bytes of common header, then the
//! syscall number (4 bytes + 4 padding), then the arguments, 8 bytes each, from offset 16.
//! This layout is the same on x86_64 and aarch64.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{Array, RingBuf},
    programs::TracePointContext,
};
use wg_sensor_common::{opens_for_write, FileEvent, KIND_OPEN_WRITE, KIND_RENAME, KIND_UNLINK};

/// 8 MiB. The kernel needs a power of two that is a multiple of the page size.
#[map(name = "WG_EVENTS")]
static EVENTS: RingBuf = RingBuf::with_byte_size(8 * 1024 * 1024, 0);

/// Slot 0: process id of the loader. Events of that process are not reported.
#[map(name = "WG_CONFIG")]
static CONFIG: Array<u32> = Array::with_max_entries(1, 0);

/// Slot 0: number of events lost because the ring buffer was full.
#[map(name = "WG_DROPS")]
static DROPS: Array<u64> = Array::with_max_entries(1, 0);

#[inline(always)]
fn count_drop() {
    if let Some(p) = DROPS.get_ptr_mut(0) {
        // A plain add: a small error under heavy load is fine for a statistic.
        unsafe { *p += 1 };
    }
}

/// Paths that are never user data. They are skipped in the kernel to save ring buffer space.
#[inline(always)]
fn noisy(path: &[u8], len: usize) -> bool {
    // With the slash at the end: "/devel" or "/system" can be user data.
    (len >= 6
        && path[0] == b'/'
        && path[1] == b'p'
        && path[2] == b'r'
        && path[3] == b'o'
        && path[4] == b'c'
        && path[5] == b'/')
        || (len >= 5
            && path[0] == b'/'
            && path[4] == b'/'
            && ((path[1] == b's' && path[2] == b'y' && path[3] == b's')
                || (path[1] == b'd' && path[2] == b'e' && path[3] == b'v')))
}

#[inline(always)]
fn read_arg<T>(ctx: &TracePointContext, off: usize) -> Option<T> {
    unsafe { ctx.read_at::<T>(off) }.ok()
}

#[inline(always)]
fn emit(kind: u32, flags: u32, dirfd: i32, path1: *const u8, path2: *const u8) -> Result<(), i32> {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if let Some(own) = CONFIG.get(0) {
        if *own == tgid {
            return Ok(());
        }
    }
    let Some(mut entry) = EVENTS.reserve::<FileEvent>(0) else {
        count_drop();
        return Ok(());
    };
    let ev = entry.as_mut_ptr();
    unsafe {
        (*ev).kind = kind;
        (*ev).flags = flags;
        (*ev).pid = tgid;
        (*ev).tid = bpf_get_current_pid_tgid() as u32;
        (*ev).uid = bpf_get_current_uid_gid() as u32;
        (*ev).dirfd = dirfd as u32;
        (*ev).path_len = 0;
        (*ev).path2_len = 0;
        (*ev).comm = bpf_get_current_comm().unwrap_or([0; 16]);
        let len = match bpf_probe_read_user_str_bytes(path1, &mut (*ev).path) {
            Ok(s) => s.len(),
            Err(_) => 0,
        };
        if len == 0 || noisy(&(*ev).path, len) {
            entry.discard(0);
            return Ok(());
        }
        (*ev).path_len = len as u32;
        if !path2.is_null() {
            let len2 = match bpf_probe_read_user_str_bytes(path2, &mut (*ev).path2) {
                Ok(s) => s.len(),
                Err(_) => 0,
            };
            (*ev).path2_len = len2 as u32;
        }
    }
    entry.submit(0);
    Ok(())
}

// openat(dfd @16, filename @24, flags @32, mode @40)
#[tracepoint(category = "syscalls", name = "sys_enter_openat")]
pub fn wg_sys_enter_openat(ctx: TracePointContext) -> u32 {
    let _ = try_open(&ctx, 16, 24, 32);
    0
}

// open(filename @16, flags @24, mode @32)
#[tracepoint(category = "syscalls", name = "sys_enter_open")]
pub fn wg_sys_enter_open(ctx: TracePointContext) -> u32 {
    let _ = try_open(&ctx, 0, 16, 24);
    0
}

#[inline(always)]
fn try_open(
    ctx: &TracePointContext,
    dfd_off: usize,
    name_off: usize,
    flags_off: usize,
) -> Result<(), i32> {
    let flags: u64 = read_arg(ctx, flags_off).ok_or(-1)?;
    let flags = flags as u32;
    if !opens_for_write(flags) {
        return Ok(());
    }
    let dfd: i32 = if dfd_off == 0 {
        -100
    } else {
        read_arg::<u64>(ctx, dfd_off).ok_or(-1)? as i32
    };
    let name: u64 = read_arg(ctx, name_off).ok_or(-1)?;
    emit(
        KIND_OPEN_WRITE,
        flags,
        dfd,
        name as *const u8,
        core::ptr::null(),
    )
}

// renameat2(olddfd @16, oldname @24, newdfd @32, newname @40, flags @48)
#[tracepoint(category = "syscalls", name = "sys_enter_renameat2")]
pub fn wg_sys_enter_renameat2(ctx: TracePointContext) -> u32 {
    let _ = try_rename(&ctx, 16, 24, 40);
    0
}

// renameat(olddfd @16, oldname @24, newdfd @32, newname @40)
#[tracepoint(category = "syscalls", name = "sys_enter_renameat")]
pub fn wg_sys_enter_renameat(ctx: TracePointContext) -> u32 {
    let _ = try_rename(&ctx, 16, 24, 40);
    0
}

// rename(oldname @16, newname @24)
#[tracepoint(category = "syscalls", name = "sys_enter_rename")]
pub fn wg_sys_enter_rename(ctx: TracePointContext) -> u32 {
    let _ = try_rename(&ctx, 0, 16, 24);
    0
}

#[inline(always)]
fn try_rename(
    ctx: &TracePointContext,
    dfd_off: usize,
    old_off: usize,
    new_off: usize,
) -> Result<(), i32> {
    let dfd: i32 = if dfd_off == 0 {
        -100
    } else {
        read_arg::<u64>(ctx, dfd_off).ok_or(-1)? as i32
    };
    let old: u64 = read_arg(ctx, old_off).ok_or(-1)?;
    let new: u64 = read_arg(ctx, new_off).ok_or(-1)?;
    emit(KIND_RENAME, 0, dfd, old as *const u8, new as *const u8)
}

// unlinkat(dfd @16, pathname @24, flag @32)
#[tracepoint(category = "syscalls", name = "sys_enter_unlinkat")]
pub fn wg_sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    let _ = try_unlink(&ctx, 16, 24);
    0
}

// unlink(pathname @16)
#[tracepoint(category = "syscalls", name = "sys_enter_unlink")]
pub fn wg_sys_enter_unlink(ctx: TracePointContext) -> u32 {
    let _ = try_unlink(&ctx, 0, 16);
    0
}

#[inline(always)]
fn try_unlink(ctx: &TracePointContext, dfd_off: usize, name_off: usize) -> Result<(), i32> {
    let dfd: i32 = if dfd_off == 0 {
        -100
    } else {
        read_arg::<u64>(ctx, dfd_off).ok_or(-1)? as i32
    };
    let name: u64 = read_arg(ctx, name_off).ok_or(-1)?;
    emit(KIND_UNLINK, 0, dfd, name as *const u8, core::ptr::null())
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // The verifier rejects any program that can loop here, so this is never reached.
    loop {}
}

/// The kernel needs a GPL compatible license for some helpers (probe reads).
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
