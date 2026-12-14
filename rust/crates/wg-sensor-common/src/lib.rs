//! Event layout shared by the eBPF program (`rust/ebpf/wg-sensor-ebpf`) and the loader
//! in `wg-guard`. This crate is `no_std` and has no dependencies.
//!
//! The eBPF program writes one [`FileEvent`] into a ring buffer for each file action.
//! The loader reads the bytes and calls [`FileEvent::decode`]. All integers are in
//! the byte order of the machine (eBPF target `bpfel` is little endian, and so is every
//! machine that the loader supports).

#![no_std]

/// Longest path that the program copies. A longer path is cut.
pub const PATH_MAX: usize = 256;
/// Length of the process name (`comm`) field.
pub const COMM_LEN: usize = 16;
/// Name of the ring buffer map.
pub const EVENTS_MAP: &str = "WG_EVENTS";
/// Name of the map that holds the process id of the loader (that process is not reported).
pub const CONFIG_MAP: &str = "WG_CONFIG";
/// Name of the counter map: slot 0 counts events that did not fit in the ring buffer.
pub const DROPS_MAP: &str = "WG_DROPS";

/// A file was opened for writing (or created, or truncated).
pub const KIND_OPEN_WRITE: u32 = 1;
/// A file or folder was renamed. `path` is the old name, `path2` the new name.
pub const KIND_RENAME: u32 = 2;
/// A file was deleted.
pub const KIND_UNLINK: u32 = 3;

/// `open` flag bits (the same values on x86_64 and aarch64 Linux).
pub const O_WRONLY: u32 = 0o1;
pub const O_RDWR: u32 = 0o2;
pub const O_CREAT: u32 = 0o100;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;

/// Directory file descriptor value that means "the current folder".
pub const AT_FDCWD: i32 = -100;

/// Size in bytes of a [`FileEvent`].
pub const EVENT_SIZE: usize = core::mem::size_of::<FileEvent>();

/// One file action, as the kernel program reports it.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct FileEvent {
    pub kind: u32,
    /// `open` flags (only for `KIND_OPEN_WRITE`), else 0.
    pub flags: u32,
    /// Process id (the thread group id in kernel words).
    pub pid: u32,
    /// Thread id.
    pub tid: u32,
    pub uid: u32,
    /// Number of valid bytes in `path`.
    pub path_len: u32,
    /// Number of valid bytes in `path2`.
    pub path2_len: u32,
    /// Directory fd of `path`, or `AT_FDCWD` as an unsigned value.
    pub dirfd: u32,
    pub comm: [u8; COMM_LEN],
    pub path: [u8; PATH_MAX],
    pub path2: [u8; PATH_MAX],
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

impl FileEvent {
    /// An event with all fields zero.
    pub const fn zeroed() -> Self {
        FileEvent {
            kind: 0,
            flags: 0,
            pid: 0,
            tid: 0,
            uid: 0,
            path_len: 0,
            path2_len: 0,
            dirfd: 0,
            comm: [0; COMM_LEN],
            path: [0; PATH_MAX],
            path2: [0; PATH_MAX],
        }
    }

    /// Read an event from ring buffer bytes. Returns `None` if the bytes are too short
    /// or the kind is unknown. The length fields are limited to the buffer sizes.
    pub fn decode(b: &[u8]) -> Option<FileEvent> {
        if b.len() < EVENT_SIZE {
            return None;
        }
        let mut e = FileEvent::zeroed();
        e.kind = u32_at(b, 0);
        if !matches!(e.kind, KIND_OPEN_WRITE | KIND_RENAME | KIND_UNLINK) {
            return None;
        }
        e.flags = u32_at(b, 4);
        e.pid = u32_at(b, 8);
        e.tid = u32_at(b, 12);
        e.uid = u32_at(b, 16);
        e.path_len = u32_at(b, 20).min(PATH_MAX as u32);
        e.path2_len = u32_at(b, 24).min(PATH_MAX as u32);
        e.dirfd = u32_at(b, 28);
        e.comm.copy_from_slice(&b[32..32 + COMM_LEN]);
        let p = 32 + COMM_LEN;
        e.path.copy_from_slice(&b[p..p + PATH_MAX]);
        e.path2.copy_from_slice(&b[p + PATH_MAX..p + 2 * PATH_MAX]);
        Some(e)
    }

    /// The valid bytes of `path`.
    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }

    /// The valid bytes of `path2`.
    pub fn path2_bytes(&self) -> &[u8] {
        &self.path2[..self.path2_len as usize]
    }

    /// The process name bytes, up to the first zero byte.
    pub fn comm_bytes(&self) -> &[u8] {
        let n = self.comm.iter().position(|c| *c == 0).unwrap_or(COMM_LEN);
        &self.comm[..n]
    }

    /// Encode to bytes (for tests and for the loader self-test). Same layout as the kernel writes.
    pub fn encode(&self, out: &mut [u8]) -> bool {
        if out.len() < EVENT_SIZE {
            return false;
        }
        let words = [
            self.kind,
            self.flags,
            self.pid,
            self.tid,
            self.uid,
            self.path_len,
            self.path2_len,
            self.dirfd,
        ];
        for (i, w) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out[32..32 + COMM_LEN].copy_from_slice(&self.comm);
        let p = 32 + COMM_LEN;
        out[p..p + PATH_MAX].copy_from_slice(&self.path);
        out[p + PATH_MAX..p + 2 * PATH_MAX].copy_from_slice(&self.path2);
        true
    }
}

/// True if the `open` flags mean that the file can change.
pub const fn opens_for_write(flags: u32) -> bool {
    flags & (O_WRONLY | O_RDWR | O_TRUNC) != 0 || flags & O_CREAT != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> FileEvent {
        let mut e = FileEvent::zeroed();
        e.kind = KIND_RENAME;
        e.pid = 4242;
        e.tid = 4243;
        e.uid = 1000;
        e.comm[..4].copy_from_slice(b"evil");
        e.path[..6].copy_from_slice(b"/a/b.c");
        e.path_len = 6;
        e.path2[..8].copy_from_slice(b"/a/b.enc");
        e.path2_len = 8;
        e
    }

    #[test]
    fn size_is_stable() {
        assert_eq!(EVENT_SIZE, 32 + COMM_LEN + 2 * PATH_MAX);
    }

    #[test]
    fn encode_decode_round_trip() {
        let e = sample();
        let mut buf = [0u8; EVENT_SIZE];
        assert!(e.encode(&mut buf));
        let d = FileEvent::decode(&buf).unwrap();
        assert_eq!(d.kind, KIND_RENAME);
        assert_eq!(d.pid, 4242);
        assert_eq!(d.comm_bytes(), b"evil");
        assert_eq!(d.path_bytes(), b"/a/b.c");
        assert_eq!(d.path2_bytes(), b"/a/b.enc");
    }

    #[test]
    fn short_or_unknown_input_is_rejected() {
        assert!(FileEvent::decode(&[0u8; 10]).is_none());
        let buf = [0u8; EVENT_SIZE]; // kind 0
        assert!(FileEvent::decode(&buf).is_none());
    }

    #[test]
    fn lengths_are_limited() {
        let mut e = sample();
        e.path_len = 9999;
        let mut buf = [0u8; EVENT_SIZE];
        e.encode(&mut buf);
        let d = FileEvent::decode(&buf).unwrap();
        assert_eq!(d.path_bytes().len(), PATH_MAX);
    }

    #[test]
    fn write_flags() {
        assert!(!opens_for_write(0));
        assert!(opens_for_write(O_WRONLY));
        assert!(opens_for_write(O_RDWR | O_APPEND));
        assert!(opens_for_write(O_CREAT));
        assert!(opens_for_write(O_TRUNC));
    }
}
