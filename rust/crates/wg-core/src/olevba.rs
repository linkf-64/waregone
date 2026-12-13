//! VBA macro analysis of OLE files, the same as `archives.ole_macro_hits` in Python with
//! oletools 0.60.2 and olefile 0.47. Nothing is executed.
//!
//! The port copies what decides the Python result:
//!
//! * olefile: the header, the FAT (with the DIFAT), the directory tree (sorted kids,
//!   "used" entries, the lookup by lower-case name), stream reads through the FAT and
//!   the mini stream, with the olefile defect rules (only fatal defects stop the parse).
//! * `VBA_Parser.detect_vba_macros`: VBA project storages, and `Attribut\0` in any stream.
//! * `analyze_macros`: the VBA project `dir` stream, the module streams, the orphan
//!   streams with compressed code, the form strings, MS-OVBA decompression, and
//!   `VBA_Scanner` (keywords, IOCs, hex and base64 strings; Dridex decoding always fails
//!   on Python 3, and stomping detection is off for data in memory).
//!
//! Any Python exception gives the result that Python gives: no hits when it happens
//! before the macro check, only "Contains VBA macros" when it happens in the analysis.
//!
//! These files go to the Python scanner (`None`): PowerPoint files, Excel files (the XLM
//! check uses plugin_biff), VBA projects with a code page other than 1252, very deep
//! directory trees, and files that make the parse very large.

use crate::pe::Hit;
use regex::Regex;
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;
const NOSTREAM: u32 = 0xFFFF_FFFF;
const STGTY_STORAGE: u8 = 1;
const STGTY_STREAM: u8 = 2;
const MAGIC: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

/// Limits that keep Rust away from files that make Python run for a long time.
const MAX_READ: u64 = 512 << 20;
const MAX_STEPS: u64 = 16 << 20;
const MAX_DEPTH: usize = 300;

/// Why the analysis stopped.
#[derive(Debug)]
enum Stop {
    /// Python raises an exception here.
    Py,
    /// Python raises `IOError` (some callers catch only that).
    Io,
    /// This port does not copy what Python does here.
    NotInRust,
}
type R<T> = Result<T, Stop>;

// ------------------------------------------------------------------ olefile

struct Entry {
    name: String,
    etype: u8,
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
    kids: Vec<usize>,
    used: bool,
}

struct Ole<'a> {
    data: &'a [u8],
    ss: usize,
    fat: Vec<u32>,
    dir: Vec<u8>,
    entries: Vec<Option<Entry>>,
    minifat_sect: u32,
    num_minifat: u32,
    mini: Option<(Vec<u32>, Vec<u8>)>,
    read: u64,
    steps: u64,
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
/// Little-endian u32 words (`array.array('I', ...)`; a short tail is ignored).
fn words(d: &[u8]) -> impl Iterator<Item = u32> + '_ {
    d.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c))
}

/// `bytes.decode('UTF-16LE', 'replace')`.
fn utf16le(b: &[u8]) -> String {
    let units = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c));
    let mut s: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect();
    if b.len() % 2 == 1 {
        s.push('\u{FFFD}');
    }
    s
}

/// Python `bytes[:n]` for a possibly negative `n`.
fn py_head(b: &[u8], n: i64) -> &[u8] {
    let len = b.len() as i64;
    let n = if n < 0 { (len + n).max(0) } else { n.min(len) };
    &b[..n as usize]
}

/// Python `bytes[n:]` for a possibly negative `n`.
fn py_tail(b: &[u8], n: i64) -> &[u8] {
    let len = b.len() as i64;
    let n = if n < 0 { (len + n).max(0) } else { n.min(len) };
    &b[n as usize..]
}

impl<'a> Ole<'a> {
    /// `OleStream`: read a sector chain. `size` None is UNKNOWN_SIZE.
    fn chain(
        &mut self,
        fp: &[u8],
        offset: usize,
        ss: usize,
        fat: &[u32],
        mut sect: u32,
        size: Option<u64>,
    ) -> R<Vec<u8>> {
        let unknown = size.is_none();
        let size = size.unwrap_or(fat.len() as u64 * ss as u64);
        let nb = size.div_ceil(ss as u64);
        let mut out = Vec::new();
        for _ in 0..nb {
            self.steps += 1;
            if self.steps > MAX_STEPS {
                return Err(Stop::NotInRust);
            }
            if sect == ENDOFCHAIN && unknown {
                break;
            }
            if sect as usize >= fat.len() {
                break;
            }
            let pos = offset as u64 + ss as u64 * sect as u64;
            let a = (pos.min(fp.len() as u64)) as usize;
            let b = ((pos + ss as u64).min(fp.len() as u64)) as usize;
            out.extend_from_slice(&fp[a..b]);
            self.read += (b - a) as u64;
            if self.read > MAX_READ {
                return Err(Stop::NotInRust);
            }
            sect = fat[sect as usize];
        }
        if out.len() as u64 > size {
            out.truncate(size as usize);
        }
        Ok(out)
    }

    /// `getsect`: a fatal defect when the sector is not complete.
    fn getsect(&self, sect: u32) -> R<&'a [u8]> {
        let pos = self.ss as u64 * (sect as u64 + 1);
        let end = pos + self.ss as u64;
        if end > self.data.len() as u64 {
            return Err(Stop::Io);
        }
        Ok(&self.data[pos as usize..end as usize])
    }

    fn loadfat_sect(&mut self, sects: &[u32]) -> R<()> {
        for &isect in sects {
            if isect == ENDOFCHAIN || isect == FREESECT {
                break;
            }
            let s = self.getsect(isect)?;
            self.fat.extend(words(s));
            if self.fat.len() > (64 << 20) {
                return Err(Stop::NotInRust);
            }
        }
        Ok(())
    }

    fn open(data: &'a [u8]) -> R<Ole<'a>> {
        if data.len() < 512 || &data[..8] != MAGIC {
            return Err(Stop::Io);
        }
        let h = &data[..512];
        let shift = u16_at(h, 30);
        let mini_shift = u16_at(h, 32);
        if !matches!(shift, 9 | 12) || mini_shift != 6 {
            return Err(Stop::NotInRust);
        }
        let ss = 1usize << shift;
        let num_fat = u32_at(h, 44);
        let first_dir = u32_at(h, 48);
        let first_minifat = u32_at(h, 60);
        let num_minifat = u32_at(h, 64);
        let first_difat = u32_at(h, 68);
        let num_difat = u32_at(h, 72);
        let filesize = data.len() as i64;
        let nb_sect = (filesize + ss as i64 - 1) / ss as i64 - 1;
        let mut ole = Ole {
            data,
            ss,
            fat: Vec::new(),
            dir: Vec::new(),
            entries: Vec::new(),
            minifat_sect: first_minifat,
            num_minifat,
            mini: None,
            read: 0,
            steps: 0,
        };
        // loadfat
        let hdr_fat: Vec<u32> = words(&h[76..512]).collect();
        ole.loadfat_sect(&hdr_fat)?;
        if num_difat != 0 {
            if first_difat as i64 >= nb_sect {
                return Err(Stop::Io);
            }
            let per = (ss / 4 - 1) as i64;
            let nb_difat = (num_fat as i64 - 109 + per - 1).div_euclid(per);
            if num_difat as i64 != nb_difat {
                return Err(Stop::Io);
            }
            if nb_difat > 4096 {
                return Err(Stop::NotInRust);
            }
            let mut isect = first_difat;
            for _ in 0..nb_difat {
                let s = ole.getsect(isect)?;
                let difat: Vec<u32> = words(s).collect();
                ole.loadfat_sect(&difat[..per as usize])?;
                isect = difat[per as usize];
            }
            if isect != ENDOFCHAIN && isect != FREESECT {
                return Err(Stop::Io);
            }
        }
        if ole.fat.len() as i64 > nb_sect {
            ole.fat.truncate(nb_sect.max(0) as usize);
        }
        // loaddirectory
        let fat = std::mem::take(&mut ole.fat);
        let dir = ole.chain(data, ss, ss, &fat, first_dir, None);
        ole.fat = fat;
        ole.dir = dir?;
        let max_entries = ole.dir.len() / 128;
        ole.entries = (0..max_entries).map(|_| None).collect();
        if max_entries == 0 {
            return Err(Stop::Io);
        }
        ole.load_entry(0);
        ole.build_tree(0, 0)?;
        Ok(ole)
    }

    /// `_load_direntry` (the caller checks the range).
    fn load_entry(&mut self, sid: usize) {
        if self.entries[sid].is_some() {
            return;
        }
        let e = &self.dir[sid * 128..sid * 128 + 128];
        let mut namelen = u16_at(e, 64) as i64;
        if namelen > 64 {
            namelen = 64;
        }
        let name = utf16le(py_head(&e[..64], namelen - 2));
        let size_low = u32_at(e, 120) as u64;
        let size_high = u32_at(e, 124) as u64;
        let size = if self.ss == 512 {
            size_low
        } else {
            size_low + (size_high << 32)
        };
        self.entries[sid] = Some(Entry {
            name,
            etype: e[66],
            left: u32_at(e, 68),
            right: u32_at(e, 72),
            child: u32_at(e, 76),
            start: u32_at(e, 116),
            size,
            kids: Vec::new(),
            used: false,
        });
    }

    fn e(&self, sid: usize) -> &Entry {
        self.entries[sid].as_ref().unwrap()
    }

    /// `build_storage_tree`: collect the kids (each subtree is built inside
    /// `append_kids`, as in Python), then sort them by name.
    fn build_tree(&mut self, sid: usize, depth: usize) -> R<()> {
        let child = self.e(sid).child;
        if child != NOSTREAM {
            let mut kids = Vec::new();
            self.append_kids(&mut kids, child, depth + 1)?;
            kids.sort_by(|&a, &b| self.e(a).name.cmp(&self.e(b).name));
            self.entries[sid].as_mut().unwrap().kids = kids;
        }
        Ok(())
    }

    /// `append_kids`: left siblings, the entry, right siblings, then its own subtree.
    fn append_kids(&mut self, kids: &mut Vec<usize>, sid: u32, depth: usize) -> R<()> {
        if depth > MAX_DEPTH {
            return Err(Stop::NotInRust);
        }
        if sid == NOSTREAM || sid as usize >= self.entries.len() {
            return Ok(());
        }
        let sid = sid as usize;
        self.load_entry(sid);
        if self.e(sid).used {
            return Ok(());
        }
        self.entries[sid].as_mut().unwrap().used = true;
        let (left, right) = (self.e(sid).left, self.e(sid).right);
        self.append_kids(kids, left, depth + 1)?;
        kids.push(sid);
        self.append_kids(kids, right, depth + 1)?;
        self.build_tree(sid, depth + 1)
    }

    /// `listdir(streams, storages)`. Python recurses; a very deep (or cyclic, through
    /// a root entry of storage type) tree goes to Python.
    fn listdir(&self, streams: bool, storages: bool) -> R<Vec<Vec<String>>> {
        let mut out = Vec::new();
        self.list(&mut out, &mut Vec::new(), 0, streams, storages)?;
        Ok(out)
    }

    fn list(
        &self,
        out: &mut Vec<Vec<String>>,
        prefix: &mut Vec<String>,
        sid: usize,
        streams: bool,
        storages: bool,
    ) -> R<()> {
        if prefix.len() > MAX_DEPTH {
            return Err(Stop::NotInRust);
        }
        for &k in &self.e(sid).kids {
            let e = self.e(k);
            if e.etype == STGTY_STORAGE {
                prefix.push(e.name.clone());
                if storages {
                    out.push(prefix.clone());
                }
                self.list(out, prefix, k, streams, storages)?;
                prefix.pop();
            } else if e.etype == STGTY_STREAM && streams {
                let mut p = prefix.clone();
                p.push(e.name.clone());
                out.push(p);
            }
        }
        Ok(())
    }

    /// `_find` with a list of names.
    fn find(&self, path: &[String]) -> Option<usize> {
        let mut node = 0;
        for name in path {
            let low = name.to_lowercase();
            node = *self
                .e(node)
                .kids
                .iter()
                .find(|&&k| self.e(k).name.to_lowercase() == low)?;
        }
        Some(node)
    }

    /// `_find` with a string path (split at "/").
    fn find_str(&self, path: &str) -> Option<usize> {
        let parts: Vec<String> = path.split('/').map(String::from).collect();
        self.find(&parts)
    }

    fn is_stream(&self, path: &[String]) -> bool {
        self.find(path)
            .is_some_and(|s| self.e(s).etype == STGTY_STREAM)
    }

    /// `_open(start, size)`.
    fn open_stream(&mut self, start: u32, size: u64) -> R<Vec<u8>> {
        if size < 4096 {
            if self.mini.is_none() {
                // loadminifat, then the mini stream (the root entry's data)
                let root_size = self.e(0).size;
                let root_start = self.e(0).start;
                let stream_size = self.num_minifat as u64 * self.ss as u64;
                let nb_mini = root_size.div_ceil(64);
                let fat = std::mem::take(&mut self.fat);
                let s = self.chain(
                    self.data,
                    self.ss,
                    self.ss,
                    &fat,
                    self.minifat_sect,
                    Some(stream_size),
                );
                self.fat = fat;
                let s = s?;
                if s.len() % 4 != 0 {
                    return Err(Stop::Py);
                }
                let mut minifat: Vec<u32> = words(&s).collect();
                minifat.truncate(nb_mini.min(usize::MAX as u64) as usize);
                let fat = std::mem::take(&mut self.fat);
                let ms = self.chain(
                    self.data,
                    self.ss,
                    self.ss,
                    &fat,
                    root_start,
                    Some(root_size),
                );
                self.fat = fat;
                self.mini = Some((minifat, ms?));
            }
            let (minifat, ms) = self.mini.take().unwrap();
            let r = self.chain(&ms, 0, 64, &minifat, start, Some(size));
            self.mini = Some((minifat, ms));
            r
        } else {
            let fat = std::mem::take(&mut self.fat);
            let r = self.chain(self.data, self.ss, self.ss, &fat, start, Some(size));
            self.fat = fat;
            r
        }
    }

    /// `openstream(path)`: IOError when missing or not a stream.
    fn openstream(&mut self, sid: Option<usize>) -> R<Vec<u8>> {
        let sid = sid.ok_or(Stop::Io)?;
        let e = self.e(sid);
        if e.etype != STGTY_STREAM {
            return Err(Stop::Io);
        }
        let (start, size) = (e.start, e.size);
        self.open_stream(start, size)
    }
}

// ---------------------------------------------------------------- decoding

/// Python's cp1252 with errors='replace' (five bytes are undefined).
fn cp1252(b: &[u8]) -> String {
    const HI: [u16; 32] = [
        0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
        0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
    ];
    b.iter()
        .map(|&c| match c {
            0x80..=0x9F => char::from_u32(HI[(c - 0x80) as usize] as u32).unwrap(),
            _ => c as char,
        })
        .collect()
}

fn utf8(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// `decompress_stream` (MS-OVBA 2.4.1), with Python's errors and negative indices.
fn decompress(c: &[u8]) -> R<Vec<u8>> {
    if c.is_empty() || c[0] != 1 {
        return Err(Stop::Py);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut cur = 1usize;
    while cur < c.len() {
        let start = cur;
        if start + 2 > c.len() {
            return Err(Stop::Py); // struct.error
        }
        let hdr = u16_at(c, start);
        let size = (hdr & 0x0FFF) as usize + 3;
        if (hdr >> 12) & 7 != 3 {
            return Err(Stop::Py);
        }
        let flag = (hdr >> 15) & 1;
        if (flag == 1 && size > 4098) || (flag == 0 && size != 4098) {
            return Err(Stop::Py);
        }
        let end = c.len().min(start + size);
        cur = start + 2;
        if flag == 0 {
            out.extend_from_slice(&c[cur.min(c.len())..(cur + 4096).min(c.len())]);
            cur += 4096;
        } else {
            let chunk_start = out.len();
            while cur < end {
                let flags = c[cur];
                cur += 1;
                for bit in 0..8 {
                    if cur >= end {
                        break;
                    }
                    if (flags >> bit) & 1 == 0 {
                        out.push(c[cur]);
                        cur += 1;
                    } else {
                        if cur + 2 > c.len() {
                            return Err(Stop::Py);
                        }
                        let token = u16_at(c, cur) as u32;
                        let diff = out.len() - chunk_start;
                        if diff == 0 {
                            return Err(Stop::Py); // math.log(0)
                        }
                        let bits = (usize::BITS - (diff - 1).leading_zeros()).max(4);
                        if bits > 16 {
                            return Err(Stop::Py); // negative shift count
                        }
                        let len_mask = 0xFFFFu32 >> bits;
                        let length = (token & len_mask) as usize + 3;
                        let offset = ((token & !len_mask & 0xFFFF) >> (16 - bits)) as usize + 1;
                        let src = out.len() as i64 - offset as i64;
                        for i in src..src + length as i64 {
                            let n = out.len() as i64;
                            let j = if i < 0 { n + i } else { i };
                            if j < 0 || j >= n {
                                return Err(Stop::Py);
                            }
                            out.push(out[j as usize]);
                        }
                        cur += 2;
                        if out.len() > (64 << 20) {
                            return Err(Stop::NotInRust);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- VBA project

/// A `BytesIO` with `struct.unpack` reads (struct.error on a short read).
struct Rd<'b> {
    d: &'b [u8],
    p: usize,
}
impl Rd<'_> {
    fn bytes(&mut self, n: u64) -> &[u8] {
        let a = self.p.min(self.d.len());
        let b = (self.p as u64).saturating_add(n).min(self.d.len() as u64) as usize;
        self.p = b.max(self.p);
        &self.d[a..b]
    }
    fn u16(&mut self) -> R<u16> {
        let b = self.bytes(2);
        if b.len() != 2 {
            return Err(Stop::Py);
        }
        Ok(u16_at(b, 0))
    }
    fn u32(&mut self) -> R<u32> {
        let b = self.bytes(4);
        if b.len() != 4 {
            return Err(Stop::Py);
        }
        Ok(u32_at(b, 0))
    }
}

/// `VBA_Project.__init__` up to the PROJECTMODULES record. Returns the reader.
fn parse_project_header(rd: &mut Rd) -> R<()> {
    rd.u16()?;
    rd.u32()?;
    rd.u32()?; // syskind
    let mut id = rd.u16()?;
    if id == 0x004A {
        rd.u32()?;
        rd.u32()?;
        id = rd.u16()?;
    }
    let _ = id;
    rd.u32()?;
    rd.u32()?; // lcid
    rd.u16()?;
    rd.u32()?;
    rd.u32()?; // lcidinvoke
    rd.u16()?;
    rd.u32()?;
    let codepage = rd.u16()?;
    if codepage != 1252 {
        return Err(Stop::NotInRust);
    }
    rd.u16()?;
    let n = rd.u32()?;
    rd.bytes(n as u64); // project name
    rd.u16()?;
    let n = rd.u32()?;
    rd.bytes(n as u64); // docstring
    rd.u16()?;
    let n = rd.u32()?;
    rd.bytes(n as u64); // docstring unicode
    rd.u16()?;
    let n = rd.u32()?;
    rd.bytes(n as u64); // helpfile1
    rd.u16()?;
    let n = rd.u32()?;
    rd.bytes(n as u64); // helpfile2
    rd.u16()?;
    rd.u32()?;
    rd.u32()?; // helpcontext
    rd.u16()?;
    rd.u32()?;
    rd.u32()?; // libflags
    rd.u16()?;
    rd.u32()?;
    rd.u32()?;
    rd.u16()?; // version
    rd.u16()?;
    let n = rd.u32()?;
    rd.bytes(n as u64); // constants
    rd.u16()?;
    let n = rd.u32()?;
    rd.bytes(n as u64); // constants unicode
    loop {
        let mut check = rd.u16()?;
        if check == 0x000F {
            break;
        }
        if check == 0x0016 {
            let n = rd.u32()?;
            rd.bytes(n as u64);
            let reserved = rd.u16()?;
            if reserved == 0x003E {
                let n = rd.u32()?;
                rd.bytes(n as u64);
                continue;
            }
            check = reserved;
        }
        match check {
            0x0033 => {
                let n = rd.u32()?;
                rd.bytes(n as u64);
            }
            0x002F => {
                rd.u32()?;
                let n = rd.u32()?;
                rd.bytes(n as u64);
                rd.u32()?;
                rd.u16()?;
                let check2 = rd.u16()?;
                if check2 == 0x0016 {
                    let n = rd.u32()?;
                    rd.bytes(n as u64);
                    let reserved = rd.u16()?;
                    if reserved == 0x003E {
                        let n = rd.u32()?;
                        rd.bytes(n as u64);
                        rd.u16()?;
                    }
                }
                rd.u32()?;
                let n = rd.u32()?;
                rd.bytes(n as u64);
                rd.u32()?;
                rd.u16()?;
                rd.bytes(16);
                rd.u32()?;
            }
            0x000D => {
                rd.u32()?;
                let n = rd.u32()?;
                rd.bytes(n as u64);
                rd.u32()?;
                rd.u16()?;
            }
            0x000E => {
                rd.u32()?;
                let n = rd.u32()?;
                rd.bytes(n as u64);
                let n = rd.u32()?;
                rd.bytes(n as u64);
                rd.u32()?;
                rd.u16()?;
            }
            _ => return Err(Stop::Py), // UnexpectedDataError
        }
    }
    Ok(())
}

/// One `VBA_Module`: (code_path, code).
fn parse_module(ole: &mut Ole, rd: &mut Rd, vba_root: &str) -> R<(Option<String>, Option<String>)> {
    rd.u16()?;
    let n = rd.u32()?;
    let name = cp1252(rd.bytes(n as u64));
    let mut name_u = None;
    let mut stream = None;
    let mut stream_u = None;
    let mut textoffset: Option<u32> = None;
    let mut sec = Some(rd.u16()?);
    if sec == Some(0x0047) {
        let n = rd.u32()?;
        name_u = Some(utf16le(rd.bytes(n as u64)));
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x001A) {
        let n = rd.u32()?;
        stream = Some(cp1252(rd.bytes(n as u64)));
        rd.u16()?;
        let n = rd.u32()?;
        stream_u = Some(utf16le(rd.bytes(n as u64)));
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x001C) {
        let n = rd.u32()?;
        rd.bytes(n as u64);
        rd.u16()?;
        let n = rd.u32()?;
        rd.bytes(n as u64);
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x0031) {
        rd.u32()?;
        textoffset = Some(rd.u32()?);
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x001E) {
        rd.u32()?;
        rd.u32()?;
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x002C) {
        rd.u32()?;
        rd.u16()?;
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x0021) || sec == Some(0x0022) {
        rd.u32()?;
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x0025) {
        rd.u32()?;
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x0028) {
        rd.u32()?;
        sec = Some(rd.u16()?);
    }
    if sec == Some(0x002B) {
        rd.u32()?;
    }
    let mut code_path = None;
    let mut code_data = None;
    for s in [stream, stream_u, Some(name), name_u].into_iter().flatten() {
        let path = format!("{vba_root}VBA/{s}");
        let sid = ole.find_str(&path);
        code_path = Some(path);
        match ole.openstream(sid) {
            Ok(d) => {
                code_data = Some(d);
                break;
            }
            Err(Stop::Io) => continue,
            Err(e) => return Err(e),
        }
    }
    let Some(code_data) = code_data else {
        return Ok((code_path, None));
    };
    let code_data = py_tail(&code_data, textoffset.map_or(0, |t| t as i64));
    if code_data.is_empty() {
        return Ok((code_path, None));
    }
    let code = decompress(code_data)?;
    Ok((code_path, Some(cp1252(&code))))
}

/// `_extract_vba` for one project, as consumed by `extract_macros`: the module codes
/// until the first error, and the stream ids of those modules.
fn extract_project(
    ole: &mut Ole,
    (vba_root, project_path, dir_path): &(String, String, String),
    codes: &mut Vec<Option<String>>,
    ids: &mut HashSet<usize>,
) -> R<()> {
    let sid = ole.find_str(dir_path);
    let dir = ole.openstream(sid)?;
    let dir = decompress(&dir)?;
    let mut rd = Rd { d: &dir, p: 0 };
    parse_project_header(&mut rd)?;
    let sid = ole.find_str(project_path);
    ole.openstream(sid)?; // parse_project_stream (only the file extensions)
    rd.u32()?;
    let count = rd.u16()?;
    rd.u16()?;
    rd.u32()?;
    rd.u16()?;
    for _ in 0..count {
        let (path, code) = parse_module(ole, &mut rd, vba_root)?;
        let Some(path) = path else {
            return Err(Stop::Py); // _find(None): TypeError
        };
        let sid = ole.find_str(&path).ok_or(Stop::Io)?;
        ids.insert(sid);
        codes.push(code);
    }
    Ok(())
}

// ------------------------------------------------------------------ scanner

/// `[\t\r\n\x20-\xFF]{5,}` (form strings) and `\x00Attribut[^e]` (orphan code).
static PRINTABLE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"(?-u)[\t\r\n\x20-\xFF]{5,}").unwrap());
static ORPHAN: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"(?i-u)\x00Attribut[^e]").unwrap());

const AUTOEXEC: &[(&str, &[&str])] = &[
    ("w", &["AutoExec", "AutoOpen", "DocumentOpen"]),
    (
        "w",
        &[
            "AutoExit",
            "AutoClose",
            "Document_Close",
            "DocumentBeforeClose",
        ],
    ),
    ("w", &["DocumentChange"]),
    ("w", &["AutoNew", "Document_New", "NewDocument"]),
    ("w", &["Document_Open"]),
    ("w", &["Document_BeforeClose"]),
    (
        "w",
        &[
            "Auto_Open",
            "Workbook_Open",
            "Workbook_Activate",
            "Auto_Ope",
        ],
    ),
    (
        "w",
        &["Auto_Close", "Workbook_Close", "Workbook_BeforeClose"],
    ),
    ("w", &["Worksheet_Calculate"]),
];
const AUTOEXEC_RX: &[&str] = &[
    r"\w+_Painted",
    r"\w+_Painting",
    r"\w+_GotFocus",
    r"\w+_LostFocus",
    r"\w+_MouseHover",
    r"\w+_Click",
    r"\w+_Change",
    r"\w+_Resize",
    r"\w+_BeforeNavigate2",
    r"\w+_BeforeScriptExecute",
    r"\w+_DocumentComplete",
    r"\w+_DownloadBegin",
    r"\w+_DownloadComplete",
    r"\w+_FileDownload",
    r"\w+_NavigateComplete2",
    r"\w+_NavigateError",
    r"\w+_ProgressChange",
    r"\w+_PropertyChange",
    r"\w+_SetSecureLockIcon",
    r"\w+_StatusTextChange",
    r"\w+_TitleChange",
    r"\w+_MouseMove",
    r"\w+_MouseEnter",
    r"\w+_MouseLeave",
    r"\w+_Layout",
    r"\w+_OnConnecting",
    r"\w+_FollowHyperlink",
    r"\w+_ContentControlOnEnter",
];
const SUSPICIOUS: &[&str] = &[
    "Environ",
    "Win32_Environment",
    "Environment",
    "ExpandEnvironmentStrings",
    "HKCU\\Environment",
    "HKEY_CURRENT_USER\\Environment",
    "Open",
    "Write",
    "Put",
    "Output",
    "Print #",
    "Binary",
    "FileCopy",
    "CopyFile",
    "CopyHere",
    "CopyFolder",
    "MoveHere",
    "MoveFile",
    "MoveFolder",
    "Kill",
    "CreateTextFile",
    "ADODB.Stream",
    "WriteText",
    "SaveToFile",
    "Shell",
    "vbNormal",
    "vbNormalFocus",
    "vbHide",
    "vbMinimizedFocus",
    "vbMaximizedFocus",
    "vbNormalNoFocus",
    "vbMinimizedNoFocus",
    "WScript.Shell",
    "Run",
    "ShellExecute",
    "ShellExecuteA",
    "shell32",
    "InvokeVerb",
    "InvokeVerbEx",
    "DoIt",
    "ControlPanelItem",
    "Create",
    "MacScript",
    "AppleScript",
    "PowerShell",
    "noexit",
    "ExecutionPolicy",
    "noprofile",
    "command",
    "EncodedCommand",
    "invoke-command",
    "scriptblock",
    "Invoke-Expression",
    "AuthorizationManager",
    "Start-Process",
    "CALL",
    "Application.Visible",
    "ShowWindow",
    "SW_HIDE",
    "MkDir",
    "ActiveWorkbook.SaveAs",
    "Application.AltStartupPath",
    "CreateObject",
    "GetObject",
    "New-Object",
    "Shell.Application",
    "ExecuteExcel4Macro",
    "Windows",
    "FindWindow",
    "Lib",
    "libc.dylib",
    "dylib",
    "CreateThread",
    "CreateUserThread",
    "VirtualAlloc",
    "VirtualAllocEx",
    "RtlMoveMemory",
    "WriteProcessMemory",
    "SetContextThread",
    "QueueApcThread",
    "WriteVirtualMemory",
    "VirtualProtect",
    "SetTimer",
    "URLDownloadToFileA",
    "Msxml2.XMLHTTP",
    "Microsoft.XMLHTTP",
    "MSXML2.ServerXMLHTTP",
    "User-Agent",
    "Net.WebClient",
    "DownloadFile",
    "DownloadString",
    "SendKeys",
    "AppActivate",
    "CallByName",
    "Chr",
    "ChrB",
    "ChrW",
    "StrReverse",
    "Xor",
    "RegOpenKeyExA",
    "RegOpenKeyEx",
    "RegCloseKey",
    "RegQueryValueExA",
    "RegQueryValueEx",
    "RegRead",
    r"SYSTEM\ControlSet001\Services\Disk\Enum",
    "VIRTUAL",
    "VMWARE",
    "VBOX",
    "GetVolumeInformationA",
    "GetVolumeInformation",
    "1824245000",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId",
    "76487-337-8429955-22614",
    "andy",
    r"C:\exec\exec.exe",
    "popupkiller",
    "SbieDll.dll",
    "SandboxieControlWndClass",
    r"C:\file.exe",
    "currentuser",
    "Schmidti",
    "Afx:400000:0",
    "AccessVBOM",
    "VBAWarnings",
    "ProtectedView",
    "DisableAttachementsInPV",
    "DisableInternetFilesInPV",
    "DisableUnsafeLocationsInPV",
    "blockcontentexecutionfrominternet",
    "VBProject",
    "VBComponents",
    "CodeModule",
    "AddFromString",
    "FORMULA.FILL",
];
const SUSPICIOUS_RX: &[&str] = &[
    r"\.\s*Variables",
    r"EnumSystemLanguageGroupsW?",
    r"EnumDateFormats(?:W|(?:Ex){1,2})?",
    "system",
    "popen",
    r"exec[lv][ep]?",
    // `(?<!Could contain following functions: )EXEC` and REGISTER: see LOOKBEHIND
    r"Could contain following functions: EXEC",
    r"Could contain following functions: REGISTER",
];
const LOOKBEHIND: &[&str] = &["EXEC", "REGISTER"];
const LB_PREFIX: &str = "could contain following functions: ";

fn kw_rx(body: &str) -> Regex {
    Regex::new(&format!(r"(?i)\b{body}\b")).unwrap()
}

struct Tables {
    autoexec: Vec<Regex>,
    suspicious: Vec<Regex>,
    lookbehind: Vec<Regex>,
    url: Regex,
    ipv4: Regex,
    email: Regex,
    exe: Regex,
    hex: Regex,
    base64: Regex,
}

static T: LazyLock<Tables> = LazyLock::new(|| {
    let n255 = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])";
    let ipv4 = format!(r"(?:{n255}\.){{3}}{n255}");
    let dns = r"(?:[a-zA-Z0-9\-\.]+\.(?:xn--[a-zA-Z0-9]{4,20}|[a-zA-Z]{2,20}))";
    let server = format!("(?:{ipv4}|{dns})");
    let path = r#"(?:/[a-zA-Z0-9\-\._\?,'/\\\+&%\$#=~]*)?"#;
    let url = format!(r"\b(?:http|ftp)s?://{server}(?::[0-9]{{1,5}})?{path}");
    Tables {
        autoexec: AUTOEXEC
            .iter()
            .flat_map(|(_, kws)| kws.iter().map(|k| kw_rx(&regex::escape(k))))
            .chain(AUTOEXEC_RX.iter().map(|r| kw_rx(r)))
            .collect(),
        suspicious: SUSPICIOUS
            .iter()
            .map(|k| kw_rx(&regex::escape(k)))
            .chain(SUSPICIOUS_RX.iter().map(|r| kw_rx(r)))
            .collect(),
        lookbehind: LOOKBEHIND.iter().map(|k| kw_rx(k)).collect(),
        url: Regex::new(&url).unwrap(),
        ipv4: Regex::new(&ipv4).unwrap(),
        // Python writes '\b' (a backspace character) at the end of this pattern.
        email: Regex::new(&format!(r"(?i)\b[A-Z0-9._%+-]+@{server}\x08")).unwrap(),
        exe: Regex::new(
            r"(?i)\b\w+\.(EXE|PIF|GADGET|MSI|MSP|MSC|VBS|VBE|VB|JSE|JS|WSF|WSC|WSH|WS|BAT|CMD|DLL|SCR|HTA|CPL|CLASS|JAR|PS1XML|PS1|PS2XML|PS2|PSC1|PSC2|SCF|LNK|INF|REG)\b",
        )
        .unwrap(),
        hex: Regex::new(r"(?:[0-9A-Fa-f]{2}){4,}").unwrap(),
        base64: Regex::new(
            r#""(?:[A-Za-z0-9+/]{4}){1,}(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)?""#,
        )
        .unwrap(),
    }
});

/// Python `str.isalnum()` or "_" (the `\w` of `re` for str patterns).
fn py_word(c: char) -> bool {
    static W: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\p{L}\p{N}_]$").unwrap());
    let mut b = [0u8; 4];
    W.is_match(c.encode_utf8(&mut b))
}

/// Python `str.isspace()`.
fn py_space(c: char) -> bool {
    matches!(c, '\t'..='\r' | '\x1c'..='\x1f' | ' ') || (!c.is_ascii() && c.is_whitespace())
}

/// The text that Rust regexes search: one char for each char of `s`, with Python's
/// meaning of `\w`, `\s` and (for `fold`) case-insensitive matches to ASCII letters:
/// ASCII stays, other word chars become 'ж', other spaces U+2000, the rest U+0001.
/// `map[i]` is the byte offset in `s` of the char at byte offset `i` of the text.
struct Probe {
    text: String,
    map: Vec<usize>,
}

fn probe(s: &str, fold: bool) -> Probe {
    let mut text = String::with_capacity(s.len());
    let mut map = Vec::with_capacity(s.len() + 1);
    for (i, c) in s.char_indices() {
        let p = if c.is_ascii() {
            if ('\x1c'..='\x1f').contains(&c) {
                '\u{2000}'
            } else {
                c
            }
        } else if fold && matches!(c, '\u{130}' | '\u{131}') {
            'i'
        } else if fold && c == '\u{17F}' {
            's'
        } else if fold && c == '\u{212A}' {
            'k'
        } else if py_word(c) {
            'ж'
        } else if py_space(c) {
            '\u{2000}' // matches \s, but not a literal space
        } else {
            '\x01'
        };
        for _ in 0..p.len_utf8() {
            map.push(i);
        }
        text.push(p);
    }
    map.push(s.len());
    Probe { text, map }
}

fn group<'s>(s: &'s str, p: &Probe, m: regex::Match) -> &'s str {
    &s[p.map[m.start()]..p.map[m.end()]]
}

#[derive(Default)]
struct Found {
    autoexec: BTreeSet<String>,
    suspicious: BTreeSet<String>,
    ioc: bool,
}

/// `detect_autoexec`, `detect_suspicious` and `detect_patterns` on one code text.
fn scan_code(code: &str, plain: bool, f: &mut Found) {
    if code.is_empty() {
        return;
    }
    let t = &*T;
    let pi = probe(code, true);
    let pc = probe(code, false);
    for rx in &t.autoexec {
        if let Some(m) = rx.find(&pi.text) {
            f.autoexec.insert(group(code, &pi, m).to_string());
        }
    }
    for rx in &t.suspicious {
        if let Some(m) = rx.find(&pi.text) {
            f.suspicious.insert(group(code, &pi, m).to_string());
        }
    }
    for rx in &t.lookbehind {
        for m in rx.find_iter(&pi.text) {
            let before = &pi.text[..m.start()];
            let ok = before.len() < LB_PREFIX.len()
                || !before.is_char_boundary(before.len() - LB_PREFIX.len())
                || !before[before.len() - LB_PREFIX.len()..].eq_ignore_ascii_case(LB_PREFIX);
            if ok {
                f.suspicious.insert(group(code, &pi, m).to_string());
                break;
            }
        }
    }
    if plain && code.contains('\x08') {
        f.suspicious.insert("\x08".to_string());
    }
    if !f.ioc {
        let excluded = |v: &str| {
            v.starts_with("http://schemas.openxmlformats.org/")
                || v.starts_with("http://schemas.microsoft.com/")
        };
        f.ioc = [
            (&t.url, &pc),
            (&t.ipv4, &pc),
            (&t.email, &pi),
            (&t.exe, &pi),
        ]
        .iter()
        .any(|(rx, p)| rx.find_iter(&p.text).any(|m| !excluded(group(code, p, m))));
    }
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

fn b64decode(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            _ => 63,
        }
    };
    let mut out = Vec::new();
    for q in s.as_bytes().chunks(4) {
        let pad = q.iter().filter(|&&c| c == b'=').count();
        let mut n = 0u32;
        for &c in q {
            n = (n << 6) | if c == b'=' { 0 } else { val(c) };
        }
        let b = n.to_be_bytes();
        out.extend_from_slice(&b[1..4 - pad]);
    }
    out
}

/// `VBA_Scanner(code).scan()` reduced to what `ole_macro_hits` uses.
fn scan(code: &str) -> Found {
    let t = &*T;
    let code = code
        .replace(" _\r\n", " ")
        .replace(" _\r", " ")
        .replace(" _\n", " ");
    let pc = probe(&code, false);
    let mut seen = HashSet::new();
    let mut hexes = Vec::new();
    for m in t.hex.find_iter(&pc.text) {
        let v = group(&code, &pc, m);
        if seen.insert(v.to_string()) {
            hexes.push(v.to_string());
        }
    }
    let rev = code.to_ascii_lowercase().contains("strreverse");
    let (mut c_hex, mut c_hex_rev, mut c_rev_hex) = (String::new(), String::new(), String::new());
    for v in &hexes {
        let decoded = utf8(&unhex(v));
        c_hex.push('\n');
        c_hex.push_str(&decoded);
        if rev {
            c_hex_rev.push('\n');
            c_hex_rev.extend(decoded.chars().rev());
            let r: String = v.chars().rev().collect();
            c_rev_hex.push('\n');
            c_rev_hex.push_str(&utf8(&unhex(&r)));
        }
    }
    let mut seen = HashSet::new();
    let mut c_b64 = String::new();
    let mut any_b64 = false;
    for m in t.base64.find_iter(&pc.text) {
        let v = group(&code, &pc, m).trim_matches('"');
        if !v
            .bytes()
            .any(|c| c.is_ascii_alphabetic() && !matches!(c.to_ascii_lowercase(), b'a'..=b'f'))
        {
            continue;
        }
        const WHITE: [&str; 10] = [
            "thisdocument",
            "thisworkbook",
            "test",
            "temp",
            "http",
            "open",
            "exit",
            "kernel32",
            "virtualalloc",
            "createthread",
        ];
        if !seen.contains(v) && !WHITE.contains(&v.to_ascii_lowercase().as_str()) {
            seen.insert(v.to_string());
            any_b64 = true;
            c_b64.push('\n');
            c_b64.push_str(&utf8(&b64decode(v)));
        }
    }
    let mut f = Found::default();
    scan_code(&code, true, &mut f);
    for c in [&c_hex, &c_hex_rev, &c_rev_hex, &c_b64] {
        scan_code(c, false, &mut f);
    }
    if !hexes.is_empty() {
        f.suspicious.insert("Hex Strings".into());
    }
    if any_b64 {
        f.suspicious.insert("Base64 Strings".into());
    }
    f
}

// --------------------------------------------------------------------- main

/// `archives.ole_macro_hits(data)` with oletools. `None`: send the file to Python.
pub fn macro_hits(data: &[u8]) -> Option<Vec<Hit>> {
    match run(data) {
        Ok(h) => Some(h),
        Err(Stop::NotInRust) => None,
        Err(_) => Some(Vec::new()),
    }
}

fn run(data: &[u8]) -> R<Vec<Hit>> {
    let mut ole = Ole::open(data)?;
    // open_ppt: PptParser accepts only root streams with "Current User" and
    // "PowerPoint Document".
    let streams = ole.listdir(true, false)?;
    if streams.iter().all(|s| s.len() == 1) {
        let names: Vec<String> = streams.iter().map(|s| s[0].to_lowercase()).collect();
        if names.iter().any(|n| n == "current user")
            && names.iter().any(|n| n == "powerpoint document")
        {
            return Err(Stop::NotInRust);
        }
    }
    // detect_vba_macros
    let mut projects = Vec::new();
    for storage in ole.listdir(false, true)? {
        let last = storage.last().unwrap();
        if last.len() != 3 || !last.eq_ignore_ascii_case("vba") {
            continue;
        }
        let mut root = storage[..storage.len() - 1].join("/");
        if !root.is_empty() {
            root.push('/');
        }
        let is_stream = |p: &str| {
            ole.find_str(p)
                .is_some_and(|s| ole.e(s).etype == STGTY_STREAM)
        };
        let project = format!("{root}PROJECT");
        let vba_project = format!("{root}VBA/_VBA_PROJECT");
        let dir = format!("{root}VBA/dir");
        if is_stream(&project) && is_stream(&vba_project) && is_stream(&dir) {
            projects.push((root, project, dir));
        }
    }
    let mut contains = !projects.is_empty();
    for sid in 0..ole.entries.len() {
        ole.load_entry(sid);
        if ole.e(sid).etype == STGTY_STREAM {
            let (start, size) = (ole.e(sid).start, ole.e(sid).size);
            let d = ole.open_stream(start, size).map_err(|e| match e {
                Stop::NotInRust => Stop::NotInRust,
                _ => Stop::Py,
            })?;
            if memchr::memmem::find(&d, b"Attribut\x00").is_some() {
                contains = true;
            }
        }
    }
    if !contains {
        return Ok(Vec::new());
    }
    let mut hits: Vec<Hit> = vec![(25, "Contains VBA macros".into())];
    match analyze(&mut ole, &projects) {
        Ok(f) => {
            if !f.autoexec.is_empty() {
                let k: Vec<&str> = f.autoexec.iter().take(4).map(|s| s.as_str()).collect();
                hits.push((15, format!("Macro runs automatically: {}", k.join(", "))));
            }
            if !f.suspicious.is_empty() {
                let n = f.suspicious.len() as i64;
                let k: Vec<&str> = f.suspicious.iter().take(6).map(|s| s.as_str()).collect();
                hits.push((
                    (8 * n).min(30),
                    format!("Suspicious macro keywords: {}", k.join(", ")),
                ));
            }
            if f.ioc {
                hits.push((10, "Macro contains URL/IP/executable name".into()));
            }
            Ok(hits)
        }
        Err(Stop::NotInRust) => Err(Stop::NotInRust),
        Err(_) => Ok(hits),
    }
}

fn analyze(ole: &mut Ole, projects: &[(String, String, String)]) -> R<Found> {
    // detect_xlm_macros runs plugin_biff on Excel files.
    if ole.find_str("Workbook").is_some() || ole.find_str("Book").is_some() {
        return Err(Stop::NotInRust);
    }
    let mut codes: Vec<Option<String>> = Vec::new();
    let mut ids = HashSet::new();
    for p in projects {
        match extract_project(ole, p, &mut codes, &mut ids) {
            Err(Stop::NotInRust) => return Err(Stop::NotInRust),
            _ => continue,
        }
    }
    for sid in 0..ole.entries.len() {
        if ids.contains(&sid) || ole.e(sid).etype != STGTY_STREAM {
            continue;
        }
        let (start, size) = (ole.e(sid).start, ole.e(sid).size);
        let d = ole.open_stream(start, size)?;
        for m in ORPHAN.find_iter(&d) {
            let start = m.start() as i64 - 3;
            match decompress(py_tail(&d, start)) {
                Ok(code) => codes.push(Some(cp1252(&code))),
                Err(Stop::NotInRust) => return Err(Stop::NotInRust),
                Err(_) => {}
            }
        }
    }
    let mut all = String::new();
    for c in codes.into_iter().flatten() {
        all.push_str(&c);
        all.push('\n');
    }
    // extract_form_strings
    for storage in ole.listdir(false, true)? {
        let mut o = storage.clone();
        o.push("o".into());
        let mut f = storage.clone();
        f.push("f".into());
        if ole.is_stream(&o) && ole.is_stream(&f) {
            let sid = ole.find(&o);
            let d = ole.openstream(sid)?;
            for m in PRINTABLE.find_iter(&d) {
                let s = utf8(m.as_bytes());
                if s != "Tahoma" {
                    all.push_str(&s);
                    all.push('\n');
                }
            }
        }
    }
    Ok(scan(&all))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompress_literal_and_copy() {
        // "aaaaaaaa": literal 'a', then a copy token (offset 1, length 7)
        let c = [0x01, 0x03, 0xB0, 0x02, b'a', 0x04, 0x00];
        assert_eq!(decompress(&c).unwrap(), b"aaaaaaaa");
        assert!(decompress(b"").is_err());
        assert!(decompress(b"\x02").is_err());
    }

    #[test]
    fn probe_keeps_python_word_rules() {
        let s = "x²_Click İ";
        let p = probe(s, true);
        assert_eq!(p.text.chars().count(), s.chars().count());
        assert!(p.text.ends_with('i'));
        assert!(py_word('²') && !py_word('\u{301}') && py_space('\x1d'));
    }

    #[test]
    fn scanner_finds_keywords() {
        let f = scan("Sub AutoOpen()\r\nShell \"cmd.exe /c x\"\r\nEnd Sub\r\n");
        assert!(f.autoexec.contains("AutoOpen"));
        assert!(f.suspicious.contains("Shell"));
        assert!(f.ioc);
    }
}
