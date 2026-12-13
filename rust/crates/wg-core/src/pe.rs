//! Static PE analysis, the same as `waregone/detect/pescan.py` with pefile 2024.8.26.
//! Nothing is executed.
//!
//! The parser copies the pefile behaviour that the checks can see: the header and
//! section parse, `get_data` and the RVA helpers (also Python slice rules with negative
//! indices), the import directory with its limits, the resource tree, the version
//! information (with pefile's UTF-8 lengths), TLS, the overlay offset and the imphash.
//!
//! Files where pefile behaves in a way that this port does not copy return `None`, and
//! the caller sends them to the Python scanner:
//!
//! * pefile cannot load the file ("Malformed PE header" in Python), or the optional
//!   header is short or has an unknown magic
//! * pefile stops with an error that is not a `PEFormatError` (rich header, debug
//!   type 20, load configuration), or the load configuration has dynamic relocations
//! * sections that overlap in memory (pefile caches the last section it found, so
//!   the result depends on the order of the look-ups)
//! * a writable and executable section named PAGE (pefile checks for a driver)
//! * very long loops (a guard against files that make pefile run for a long time)

use crate::heuristics::py_entropy;
use md5::{Digest, Md5};
use serde_json::{Map, Value};
use std::collections::HashSet;

type I = i128;
pub type Hit = (i64, String);

/// `pescan.SUSPICIOUS_IMPORTS`.
const SUSPICIOUS_IMPORTS: [&str; 12] = [
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "IsDebuggerPresent",
    "CryptEncrypt",
    "QueueUserAPC",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
];

/// `pescan.STANDARD_SECTIONS`.
const STANDARD_SECTIONS: [&str; 34] = [
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc", ".reloc", ".tls", ".pdata",
    ".xdata", ".crt", ".didat", ".gfids", ".00cfg", ".debug", ".sdata", ".itext", ".code", ".init",
    ".fini", ".orpc", ".retplne", ".voltbl", ".rodata", ".ndata", "code", "data", "bss",
    ".detourc", ".detourd", ".text0", ".textbss", ".sxdata",
];

const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;
const HIGH_ENTROPY: f64 = 7.2;
const MAX_RESOURCES: usize = 300;
const VERSION_KEYS: [&str; 5] = [
    "CompanyName",
    "OriginalFilename",
    "InternalName",
    "ProductName",
    "FileDescription",
];

// pefile limits
const MAX_SECTIONS: usize = 0x800;
const MAX_IMPORT_SYMBOLS: u32 = 0x2000;
const MAX_IMPORT_NAME_LENGTH: I = 0x200;
const MAX_DLL_LENGTH: I = 0x200;
const MAX_RESOURCE_ENTRIES: u64 = 0x8000;
const MAX_RESOURCE_DEPTH: u32 = 32;
const RT_VERSION: u32 = 16;
/// The port gives up (Python scans the file) after this many loop steps.
const MAX_STEPS: u64 = 4_000_000;

/// The PE parse needs the Python scanner (see the module documentation).
#[derive(Debug)]
pub struct NotInRust;

/// A `PEFormatError` in pefile.
struct Fmt;

/// Python `buf[start:stop]`, with negative indices counted from the end.
fn py_slice(buf: &[u8], start: I, stop: Option<I>) -> &[u8] {
    let n = buf.len() as I;
    let norm = |x: I| (if x < 0 { x + n } else { x }).clamp(0, n);
    let a = norm(start);
    let b = stop.map_or(n, norm);
    if b <= a {
        &[]
    } else {
        &buf[a as usize..b as usize]
    }
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Python `bytes.find(sub, start, end)` (the match must end by `end`).
fn find(hay: &[u8], sub: &[u8], start: I, end: I) -> I {
    let n = hay.len() as I;
    let end = end.min(n);
    if start < 0 || start > end || end - start < sub.len() as I {
        return -1;
    }
    memchr::memmem::find(&hay[start as usize..end as usize], sub).map_or(-1, |p| p as I + start)
}

/// `pefile.cache_adjust_SectionAlignment` (with its float division).
fn adjust_section_alignment(val: u32, section_alignment: u32, file_alignment: u32) -> I {
    let sa = if section_alignment < 0x1000 {
        file_alignment
    } else {
        section_alignment
    };
    if sa != 0 && !val.is_multiple_of(sa) {
        let q = (val as f64 / sa as f64) as I;
        return sa as I * q;
    }
    val as I
}

/// `PE.dword_align`.
fn dword_align(offset: I, base: I) -> I {
    ((offset + base + 3) & 0xFFFF_FFFC) - (base & 0xFFFF_FFFC)
}

/// `pefile.is_valid_function_name` (strict characters).
fn valid_function_name(s: &[u8]) -> bool {
    s.iter()
        .all(|c| c.is_ascii_alphanumeric() || b"._?@$()<>".contains(c))
}

/// `pefile.is_valid_dos_filename`.
fn valid_dos_filename(s: &[u8]) -> bool {
    s.iter()
        .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(c))
}

/// `pescan._is_pe`.
pub fn is_pe(buf: &[u8]) -> bool {
    if buf.len() < 0x40 || &buf[..2] != b"MZ" {
        return false;
    }
    let off = u32_at(buf, 0x3C) as usize;
    off < buf.len() - 4 && &buf[off..off + 4] == b"PE\0\0"
}

/// `pescan._embedded_pe`: offset of an embedded PE image, or `None`.
fn embedded_pe(blob: &[u8]) -> Option<usize> {
    let mut pos = 0;
    while let Some(p) = memchr::memmem::find(&blob[pos..], b"MZ") {
        let at = pos + p;
        if is_pe(&blob[at..(at + 4096).min(blob.len())]) {
            return Some(at);
        }
        pos = at + 2;
        if pos > blob.len() {
            break;
        }
    }
    None
}

/// `SectionStructure.entropy_H`: counts in order of first appearance, plain sum,
/// `math.log(p, 2)` = ln(p) / ln(2).
fn entropy_h(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    let mut order: Vec<u8> = Vec::with_capacity(256);
    for &b in data {
        if counts[b as usize] == 0 {
            order.push(b);
        }
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let ln2 = 2f64.ln();
    let mut e = 0.0;
    for b in order {
        let p = counts[b as usize] as f64 / n;
        e -= p * (p.ln() / ln2);
    }
    e
}

/// Python `bytes.decode(errors="replace")`.
fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

struct Section {
    name: [u8; 8],
    vsize: u32,
    va: u32,
    srd: u32,
    ptr: u32,
    ch: u32,
    ptr_adj: I,
    va_adj: I,
    /// `contains_rva` range (`section_min_addr`, `section_max_addr`).
    lo: I,
    hi: I,
}

struct Import {
    ordinal: Option<u16>,
    name: Option<Vec<u8>>,
}

struct ImportDesc {
    dll: Vec<u8>,
    imports: Vec<Import>,
}

enum ResEntry {
    Dir(Vec<ResEntry>),
    Data { offset: u32, size: u32 },
}

/// One StringFileInfo/VarFileInfo item: its key and its string tables (each an
/// insertion-ordered dict of key to value).
struct FileInfo {
    key: Vec<u8>,
    tables: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
}

struct Pe<'a> {
    data: &'a [u8],
    header_len: usize,
    sections: Vec<Section>,
    plus: bool,
    image_base: u64,
    opt_off: usize,
    size_of_opt: u16,
    dirs: Vec<(u32, u32)>,
    import_symbols: u32,
    res_entries: u64,
    file_info: Vec<Vec<FileInfo>>,
    imports: Vec<ImportDesc>,
    resources: Option<Vec<ResEntry>>,
    tls_callbacks: Option<u64>,
    steps: u64,
}

impl<'a> Pe<'a> {
    fn step(&mut self) -> Result<(), NotInRust> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(NotInRust);
        }
        Ok(())
    }

    fn section_by_rva(&self, rva: I) -> Option<&Section> {
        self.sections.iter().find(|s| s.lo <= rva && rva < s.hi)
    }

    /// `SectionStructure.get_data(start, length)`.
    fn sec_data(&self, s: &Section, start: Option<I>, length: Option<I>) -> &'a [u8] {
        let offset = match start {
            None => s.ptr_adj,
            Some(r) => r - s.va_adj + s.ptr_adj,
        };
        let mut end = match length {
            Some(l) => offset + l,
            None => offset + s.srd as I,
        };
        let limit = s.ptr as I + s.srd as I;
        if end > limit {
            end = limit;
        }
        py_slice(self.data, offset, Some(end))
    }

    /// `PE.get_data(rva, length)`.
    fn get_data(&self, rva: I, length: Option<I>) -> Result<&'a [u8], Fmt> {
        match self.section_by_rva(rva) {
            Some(s) => Ok(self.sec_data(s, Some(rva), length)),
            None => {
                let end = length.map(|l| rva + l);
                if rva < self.header_len as I {
                    Ok(py_slice(&self.data[..self.header_len], rva, end))
                } else if rva < self.data.len() as I {
                    Ok(py_slice(self.data, rva, end))
                } else {
                    Err(Fmt)
                }
            }
        }
    }

    /// `PE.get_offset_from_rva`.
    fn offset_from_rva(&self, rva: I) -> Result<I, Fmt> {
        match self.section_by_rva(rva) {
            Some(s) => Ok(rva - s.va_adj + s.ptr_adj),
            None if rva < self.data.len() as I => Ok(rva),
            None => Err(Fmt),
        }
    }

    /// `PE.get_string_at_rva`.
    fn string_at_rva(&self, rva: I, max: I) -> Vec<u8> {
        let d = match self.section_by_rva(rva) {
            None => py_slice(self.data, rva, Some(rva + max)),
            Some(s) => self.sec_data(s, Some(rva), Some(max)),
        };
        let end = memchr::memchr(0, d).unwrap_or(d.len());
        d[..end].to_vec()
    }

    /// `PE.get_string_u_at_rva`: UTF-16LE up to a zero unit, encoded as UTF-8 (or
    /// ASCII) with `backslashreplace`. Each 16-bit unit is one character (pefile does
    /// not join surrogate pairs), so every surrogate becomes `\udxxx`.
    fn string_u_at_rva(&self, rva: I, max_length: I, ascii: bool) -> Result<Vec<u8>, Fmt> {
        if max_length == 0 {
            return Ok(Vec::new());
        }
        self.get_data(rva, Some(2))?;
        let max = max_length << 1;
        let mut requested = max.min(256);
        let mut data = self.get_data(rva, Some(requested))?.to_vec();
        let mut null_index: I = -1;
        loop {
            null_index = find(&data, b"\0\0", null_index + 1, data.len() as I);
            if null_index == -1 {
                let dl = data.len() as I;
                if dl < requested || dl == max {
                    null_index = dl >> 1;
                    break;
                }
                data.extend_from_slice(self.get_data(rva + dl, Some(max - dl))?);
                null_index = requested - 1;
                requested = max;
            } else if null_index % 2 == 0 {
                null_index >>= 1;
                break;
            }
        }
        let mut out = Vec::new();
        for c in data[..(null_index as usize) * 2].chunks(2) {
            let u = u16::from_le_bytes([c[0], c[1]]);
            if ascii && u >= 0x80 {
                let esc = if u < 0x100 {
                    format!("\\x{u:02x}")
                } else {
                    format!("\\u{u:04x}")
                };
                out.extend_from_slice(esc.as_bytes());
            } else if (0xD800..=0xDFFF).contains(&u) {
                out.extend_from_slice(format!("\\u{u:04x}").as_bytes());
            } else {
                let ch = char::from_u32(u as u32).unwrap_or('\u{FFFD}');
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
        Ok(out)
    }

    /// `UnicodeStringWrapperPostProcessor.get_pascal_16_length` (False counts as 0).
    fn word_at_rva(&self, rva: I) -> I {
        match self.get_data(rva, Some(2)) {
            Ok(d) if d.len() >= 2 => u16_at(d, 0) as I,
            _ => 0,
        }
    }

    // ---------------------------------------------------------------- imports

    /// `PE.get_import_table`. `None` is Python `None`; an empty table is `[]`.
    fn import_table(
        &mut self,
        rva0: I,
        max_length: Option<I>,
    ) -> Result<Option<Vec<u64>>, NotInRust> {
        let (flag, size): (u64, I) = if self.plus {
            (1 << 63, 8)
        } else {
            (0x8000_0000, 4)
        };
        let mut table = Vec::new();
        let mut rva = rva0;
        let mut repeated = 0;
        let mut seen32: HashSet<u64> = HashSet::new();
        let mut seen64: HashSet<u64> = HashSet::new();
        let (mut min32, mut max32, mut min64, mut max64) = (u64::MAX, 0u64, u64::MAX, 0u64);
        while rva != 0 {
            self.step()?;
            if let Some(m) = max_length {
                if rva >= rva0 + m {
                    break;
                }
            }
            if self.import_symbols > MAX_IMPORT_SYMBOLS {
                break;
            }
            self.import_symbols += 1;
            if repeated >= 15 {
                return Ok(Some(Vec::new()));
            }
            let spread = |lo: u64, hi: u64| hi.saturating_sub(lo);
            if spread(min32, max32) > 128 << 20 || spread(min64, max64) > 128 << 20 {
                return Ok(Some(Vec::new()));
            }
            let d = match self.get_data(rva, Some(size)) {
                Ok(d) if d.len() as I == size => d,
                _ => return Ok(None),
            };
            let aod = if self.plus {
                u64_at(d, 0)
            } else {
                u32_at(d, 0) as u64
            };
            if aod as I >= rva0 && aod as I <= rva {
                break;
            }
            if aod != 0 {
                if aod & flag != 0 {
                    if aod & 0x7FFF_FFFF > 0xFFFF {
                        return Ok(Some(Vec::new()));
                    }
                } else if aod >= 1 << 32 {
                    if !seen64.insert(aod) {
                        repeated += 1;
                    }
                    min64 = min64.min(aod);
                    max64 = max64.max(aod);
                } else {
                    if !seen32.insert(aod) {
                        repeated += 1;
                    }
                    min32 = min32.min(aod);
                    max32 = max32.max(aod);
                }
            }
            if aod == 0 {
                break;
            }
            rva += size;
            table.push(aod);
        }
        Ok(Some(table))
    }

    /// `PE.parse_imports`. `Err(Ok(Fmt))`-like results: the outer `Result` stops the
    /// port, the inner one is a `PEFormatError`.
    fn parse_imports(
        &mut self,
        oft: I,
        ft: I,
        max_length: I,
    ) -> Result<Result<Vec<Import>, Fmt>, NotInRust> {
        let ilt = self.import_table(oft, Some(max_length))?;
        let iat = self.import_table(ft, Some(max_length))?;
        let empty = |t: &Option<Vec<u64>>| t.as_ref().is_none_or(|v| v.is_empty());
        if empty(&iat) && empty(&ilt) {
            return Ok(Ok(Vec::new()));
        }
        let table = if !empty(&ilt) {
            ilt.unwrap()
        } else {
            iat.unwrap()
        };
        let (flag, mask): (u64, u64) = if self.plus {
            (1 << 63, 0x7FFF_FFFF_FFFF_FFFF)
        } else {
            (0x8000_0000, 0x7FFF_FFFF)
        };
        let mut out = Vec::new();
        let mut num_invalid = 0usize;
        for (idx, &aod) in table.iter().enumerate() {
            self.step()?;
            let mut ordinal = None;
            let mut name: Option<Vec<u8>> = None;
            if aod & flag != 0 {
                ordinal = Some((aod & 0xFFFF) as u16);
            } else if self.get_data((aod & mask) as I, Some(2)).is_ok() {
                // The name stays set even if get_offset_from_rva fails later.
                let n = self.string_at_rva(aod as I + 2, MAX_IMPORT_NAME_LENGTH);
                name = Some(if valid_function_name(&n) {
                    n
                } else {
                    b"*invalid*".to_vec()
                });
            }
            if ordinal.is_none() && name.is_none() {
                return Ok(Err(Fmt));
            }
            if name.as_deref() == Some(b"*invalid*".as_slice()) {
                if num_invalid > 1000 && num_invalid == idx {
                    return Ok(Err(Fmt));
                }
                num_invalid += 1;
                continue;
            }
            if ordinal.unwrap_or(0) != 0 || name.as_ref().is_some_and(|n| !n.is_empty()) {
                out.push(Import { ordinal, name });
            }
        }
        Ok(Ok(out))
    }

    /// `PE.parse_import_directory`.
    fn parse_import_directory(&mut self, mut rva: I) -> Result<Vec<ImportDesc>, NotInRust> {
        let mut descs = Vec::new();
        let mut errors = 0;
        loop {
            self.step()?;
            let d = match self.get_data(rva, Some(20)) {
                Ok(d) => d,
                Err(Fmt) => break,
            };
            let Ok(file_offset) = self.offset_from_rva(rva) else {
                break;
            };
            if d.len() < 20 || d[..20].iter().all(|&b| b == 0) {
                break;
            }
            let oft = u32_at(d, 0) as I;
            let name_rva = u32_at(d, 12) as I;
            let ft = u32_at(d, 16) as I;
            rva += 20;
            let mut max_len = self.data.len() as I - file_offset;
            if rva > oft || rva > ft {
                max_len = (rva - oft).max(rva - ft);
            }
            let imports = self.parse_imports(oft, ft, max_len)?.unwrap_or_default();
            if errors > 5 {
                break;
            }
            if imports.is_empty() {
                errors += 1;
                continue;
            }
            let mut dll = self.string_at_rva(name_rva, MAX_DLL_LENGTH);
            if !valid_dos_filename(&dll) {
                dll = b"*invalid*".to_vec();
            }
            if !dll.is_empty() {
                let mut imports = imports;
                let low = dll.to_ascii_lowercase();
                if let Some(tab) = crate::ordlookup::table(&low) {
                    for imp in imports.iter_mut().filter(|i| i.name.is_none()) {
                        if let Some(o) = imp.ordinal {
                            imp.name = Some(ord_name(tab, o));
                        }
                    }
                }
                descs.push(ImportDesc { dll, imports });
            }
        }
        Ok(descs)
    }

    /// `PE.get_imphash`.
    fn imphash(&self) -> String {
        if self.imports.is_empty() {
            return String::new();
        }
        let mut parts: Vec<String> = Vec::new();
        for e in &self.imports {
            let mut lib = lossy(&e.dll).to_lowercase();
            if let Some((stem, ext)) = lib.rsplit_once('.') {
                if ["ocx", "sys", "dll"].contains(&ext) {
                    lib = stem.to_string();
                }
            }
            let low = e.dll.to_ascii_lowercase();
            for imp in &e.imports {
                let func = match &imp.name {
                    Some(n) if !n.is_empty() => n.clone(),
                    _ => {
                        let o = imp.ordinal.unwrap_or(0);
                        match crate::ordlookup::table(&low) {
                            Some(tab) => ord_name(tab, o),
                            None => format!("ord{o}").into_bytes(),
                        }
                    }
                };
                if func.is_empty() {
                    continue;
                }
                parts.push(format!(
                    "{}.{}",
                    lib.to_lowercase(),
                    lossy(&func).to_lowercase()
                ));
            }
        }
        let digest = Md5::digest(parts.join(",").as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    // -------------------------------------------------------------- resources

    /// `PE.parse_resources_directory`.
    fn parse_resources(
        &mut self,
        mut rva: I,
        base: I,
        level: u32,
        dirs: &[I],
    ) -> Result<Option<Vec<ResEntry>>, NotInRust> {
        if level > MAX_RESOURCE_DEPTH {
            return Ok(None);
        }
        let d = match self.get_data(rva, Some(16)) {
            Ok(d) if d.len() >= 16 => d,
            _ => return Ok(None),
        };
        let n = u16_at(d, 12) as u64 + u16_at(d, 14) as u64;
        rva += 16;
        if n > 4096 {
            return Ok(None);
        }
        self.res_entries += n;
        if self.res_entries > MAX_RESOURCE_ENTRIES {
            return Ok(None);
        }
        let mut entries: Vec<ResEntry> = Vec::new();
        let mut last_name: Option<(I, I)> = None;
        for _ in 0..n {
            self.step()?;
            let e = match self.get_data(rva, Some(8)) {
                Ok(e) if e.len() >= 8 => e,
                _ => break,
            };
            let name = u32_at(e, 0);
            let otd = u32_at(e, 4);
            if name & 0x8000_0000 != 0 {
                let ustr = base + (name & 0x7FFF_FFFF) as I;
                let len16 = self.word_at_rva(ustr);
                if let Some((b, end)) = last_name {
                    if b < ustr && end >= ustr {
                        break;
                    }
                }
                last_name = Some((ustr, ustr + len16));
            }
            let target = base + (otd & 0x7FFF_FFFF) as I;
            if otd & 0x8000_0000 != 0 {
                if dirs.contains(&target) {
                    break;
                }
                let mut path = dirs.to_vec();
                path.push(target);
                match self.parse_resources(target, base, level + 1, &path)? {
                    Some(child) => entries.push(ResEntry::Dir(child)),
                    None => break,
                }
            } else {
                match self.get_data(target, Some(16)) {
                    Ok(de) if de.len() >= 16 => entries.push(ResEntry::Data {
                        offset: u32_at(de, 0),
                        size: u32_at(de, 4),
                    }),
                    _ => break,
                }
            }
            if level == 0 && name & 0xFFFF == RT_VERSION {
                // last_entry.directory.entries[0].directory.entries
                let langs: Vec<(u32, u32)> = match entries.last() {
                    Some(ResEntry::Dir(ids)) => match ids.first() {
                        Some(ResEntry::Dir(langs)) => langs
                            .iter()
                            .filter_map(|l| match l {
                                ResEntry::Data { offset, size } => Some((*offset, *size)),
                                ResEntry::Dir(_) => None,
                            })
                            .collect(),
                        _ => Vec::new(),
                    },
                    _ => Vec::new(),
                };
                for (offset, size) in langs {
                    self.parse_version_information(offset, size)?;
                }
            }
            rva += 8;
        }
        Ok(Some(entries))
    }

    /// `PE.parse_version_information` (the parts that the StringFileInfo uses).
    fn parse_version_information(&mut self, otd: u32, size: u32) -> Result<(), NotInRust> {
        let otd = otd as I;
        let Ok(start) = self.offset_from_rva(otd) else {
            return Ok(());
        };
        let raw = py_slice(self.data, start, Some(start + size as I));
        if raw.len() < 6 {
            return Ok(());
        }
        let vlen = u16_at(raw, 0) as I;
        let ustr = otd + 6;
        let section_end = self
            .section_by_rva(ustr)
            .map(|s| s.va as I + s.srd.max(s.vsize) as I);
        let vstr = match section_end {
            None => self.string_u_at_rva(ustr, 1 << 16, true),
            Some(end) => self.string_u_at_rva(ustr, (end - ustr) >> 1, true),
        };
        let Ok(vstr) = vstr else {
            return Ok(());
        };
        if vstr != b"VS_VERSION_INFO" {
            return Ok(());
        }
        let from = |o: I| py_slice(raw, o, None);
        let fixed = dword_align(6 + 2 * (vstr.len() as I + 1), otd);
        if from(fixed).len() < 52 {
            return Ok(());
        }
        let mut sfi_off = dword_align(fixed + 52, otd);
        let mut finfo: Vec<FileInfo> = Vec::new();
        loop {
            self.step()?;
            let sfi = from(sfi_off);
            if sfi.len() < 6 {
                return Ok(()); // pefile returns without adding finfo
            }
            let (l, vl, t) = (u16_at(sfi, 0) as I, u16_at(sfi, 2), u16_at(sfi, 4));
            let Ok(key) = self.string_u_at_rva(otd + sfi_off + 6, 1 << 16, false) else {
                break;
            };
            let mut item = FileInfo {
                key: key.clone(),
                tables: Vec::new(),
            };
            if key.starts_with(b"StringFileInfo") && t <= 1 && vl == 0 {
                let mut st_off = dword_align(sfi_off + 6 + 2 * (key.len() as I + 1), otd);
                loop {
                    self.step()?;
                    let st = from(st_off);
                    if st.len() < 6 {
                        break;
                    }
                    let st_len = u16_at(st, 0) as I;
                    let Ok(lang) = self.string_u_at_rva(otd + st_off + 6, 1 << 16, false) else {
                        break;
                    };
                    let mut table: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                    let mut e_off = dword_align(st_off + 6 + 2 * (lang.len() as I + 1), otd);
                    while e_off < st_off + st_len {
                        self.step()?;
                        let s = from(e_off);
                        if s.len() < 6 {
                            break;
                        }
                        let (s_len, s_vl) = (u16_at(s, 0) as I, u16_at(s, 2) as I);
                        let kr = otd + e_off + 6;
                        let Ok(k) = self.string_u_at_rva(kr, 1 << 16, false) else {
                            break;
                        };
                        if self.offset_from_rva(kr).is_err() {
                            break;
                        }
                        let v_off = dword_align(2 * (k.len() as I + 1) + e_off + 6, otd);
                        let vr = otd + v_off;
                        let Ok(v) = self.string_u_at_rva(vr, s_vl, false) else {
                            break;
                        };
                        if self.offset_from_rva(vr).is_err() {
                            break;
                        }
                        e_off = if s_len == 0 {
                            st_off + st_len
                        } else {
                            dword_align(s_len + e_off, otd)
                        };
                        // dict assignment: an old key keeps its place, the value changes
                        match table.iter_mut().find(|(old, _)| *old == k) {
                            Some(slot) => slot.1 = v,
                            None => table.push((k, v)),
                        }
                    }
                    item.tables.push(table);
                    let new = dword_align(st_len + st_off, otd);
                    if new == st_off {
                        break;
                    }
                    st_off = new;
                    if st_off >= l {
                        break;
                    }
                }
            }
            finfo.push(item);
            sfi_off = dword_align(l + sfi_off, otd);
            if l == 0 || sfi_off >= vlen {
                break;
            }
        }
        self.file_info.push(finfo);
        Ok(())
    }

    // ------------------------------------------------- other data directories

    /// `PE.parse_debug_directory`: a type-20 entry with less than 4 bytes of data
    /// stops pefile with an AttributeError.
    fn debug_ok(&mut self, rva: I, size: u32) -> Result<(), NotInRust> {
        for idx in 0..(size / 28) as I {
            self.step()?;
            let d = match self.get_data(rva + 28 * idx, Some(28)) {
                Ok(d) if d.len() >= 28 => d,
                _ => return Ok(()),
            };
            if u32_at(d, 12) == 20 {
                let (len, ptr) = (u32_at(d, 16) as I, u32_at(d, 24) as I);
                if py_slice(self.data, ptr, Some(ptr + len)).len() < 4 {
                    return Err(NotInRust);
                }
            }
        }
        Ok(())
    }

    /// `PE.parse_directory_load_config`: some sizes stop pefile with an
    /// AttributeError, and the dynamic relocations are not in the port.
    fn load_config_ok(&mut self, rva: I) -> Result<(), NotInRust> {
        const F32: [u8; 52] = [
            4, 4, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 2, 4, 4,
            4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        ];
        const F64: [u8; 52] = [
            4, 4, 2, 2, 4, 4, 4, 8, 8, 8, 8, 8, 8, 4, 2, 2, 8, 8, 8, 8, 8, 8, 8, 8, 4, 2, 2, 4, 4,
            8, 8, 8, 8, 8, 8, 8, 8, 4, 2, 2, 8, 4, 4, 8, 8, 8, 8, 8, 8, 8, 8, 8,
        ];
        let fields: &[u8] = if self.plus { &F64 } else { &F32 };
        let dir_size = match self.get_data(rva, Some(4)) {
            Ok(d) if d.len() >= 4 => Some(u32_at(d, 0) as I),
            _ => None,
        };
        let mut count = 0;
        let mut total: I = 0;
        for &f in fields {
            count += 1;
            total += f as I;
            if Some(total) == dir_size {
                break;
            }
        }
        let d = match self.get_data(rva, Some(total)) {
            Ok(d) if d.len() as I >= total => d,
            _ => return Ok(()),
        };
        if count > 35 {
            if count < 39 {
                return Err(NotInRust); // DynamicValueRelocTableOffset/Section missing
            }
            let off_pos: usize = fields[..37].iter().map(|&f| f as usize).sum();
            let reloc_off = u32_at(d, off_pos);
            let reloc_sec = u16_at(d, off_pos + 4) as usize;
            if reloc_off != 0 && reloc_sec != 0 && reloc_sec <= self.sections.len() {
                return Err(NotInRust);
            }
        }
        Ok(())
    }

    /// `PE.parse_directory_tls`: the AddressOfCallBacks field.
    fn parse_tls(&self, rva: I) -> Option<u64> {
        let size = if self.plus { 40 } else { 24 };
        let d = self.get_data(rva, Some(size)).ok()?;
        if (d.len() as I) < size {
            return None;
        }
        Some(if self.plus {
            u64_at(d, 24)
        } else {
            u32_at(d, 12) as u64
        })
    }

    /// `PE.parse_data_directories` (pefile order; a missing entry stops the loop).
    fn parse_data_directories(&mut self) -> Result<(), NotInRust> {
        // import, export, resource, debug, basereloc, tls, load_config, delay, bound,
        // exception. Export, relocations, delay and bound imports and exceptions
        // raise only PEFormatError and change nothing that the checks use.
        for idx in [1usize, 0, 2, 6, 5, 9, 10, 13, 11, 3] {
            let Some(&(va, size)) = self.dirs.get(idx) else {
                break;
            };
            if va == 0 {
                continue;
            }
            let va = va as I;
            match idx {
                1 => self.imports = self.parse_import_directory(va)?,
                2 => self.resources = self.parse_resources(va, va, 0, &[va])?,
                6 => self.debug_ok(va, size)?,
                9 => self.tls_callbacks = self.parse_tls(va),
                10 => self.load_config_ok(va)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// `PE.parse_rich_header`: pefile raises IndexError for a short header that
    /// starts with the DanS signature.
    fn rich_ok(&self) -> Result<(), NotInRust> {
        const DANS: u32 = 0x536E_6144;
        const RICH: u32 = 0x6863_6952;
        let at = find(self.data, b"Rich", 0x80, self.opt_off as I);
        if at < 0 {
            return Ok(());
        }
        let raw = py_slice(self.data, 0x80, Some(at + 8));
        let raw = &raw[..4 * (raw.len() / 4)];
        let words: Vec<u32> = raw.chunks(4).map(|c| u32_at(c, 0)).collect();
        let Some(ri) = words.iter().position(|&w| w == RICH) else {
            return Ok(());
        };
        let key = *words.get(ri + 1).ok_or(NotInRust)?;
        // data[0] ^ key != DANS or data[1] != key or data[2] != key or data[3] != key
        if words[0] ^ key != DANS {
            return Ok(());
        }
        for i in 1..4 {
            if *words.get(i).ok_or(NotInRust)? != key {
                return Ok(());
            }
        }
        Ok(())
    }

    /// `PE.get_overlay_data_start_offset`.
    fn overlay_start(&self) -> Option<I> {
        let len = self.data.len() as I;
        let mut best: (I, I) = (0, 0);
        let mut upd = |o: I, s: I| {
            if best.0 + best.1 < o + s && o + s <= len {
                best = (o, s);
            }
        };
        upd(self.opt_off as I, self.size_of_opt as I);
        for s in &self.sections {
            upd(s.ptr as I, s.srd as I);
        }
        for (idx, &(va, size)) in self.dirs.iter().enumerate() {
            if idx == 4 {
                continue;
            }
            if let Ok(o) = self.offset_from_rva(va as I) {
                upd(o, size as I);
            }
        }
        let total = best.0 + best.1;
        (len > total).then_some(total)
    }

    /// `pescan._resource_has_pe` (depth-first, last pushed first).
    fn resource_has_pe(&self) -> bool {
        let Some(root) = &self.resources else {
            return false;
        };
        let mut seen = 0;
        let mut stack: Vec<&Vec<ResEntry>> = vec![root];
        while let Some(node) = stack.pop() {
            for e in node {
                match e {
                    ResEntry::Dir(d) => stack.push(d),
                    ResEntry::Data { offset, size } => {
                        seen += 1;
                        if seen > MAX_RESOURCES {
                            return false;
                        }
                        if *size < 64 || *size > 32 << 20 {
                            continue;
                        }
                        let n = (*size).min(1 << 20) as I;
                        match self.get_data(*offset as I, Some(n)) {
                            Ok(blob) if is_pe(blob) => return true,
                            Ok(_) => {}
                            Err(Fmt) => return false, // the exception ends the check
                        }
                    }
                }
            }
        }
        false
    }

    /// `pescan._version_info`.
    fn version_info(&self) -> Map<String, Value> {
        let mut out = Map::new();
        for fi in &self.file_info {
            for item in fi {
                if item.key != b"StringFileInfo" {
                    continue;
                }
                for table in &item.tables {
                    for (k, v) in table {
                        let key = lossy(k);
                        if VERSION_KEYS.contains(&key.as_str()) && !out.contains_key(&key) {
                            let val = lossy(v);
                            let val: String = val
                                .trim_matches(|c| c == '\0' || c == ' ')
                                .chars()
                                .take(200)
                                .collect();
                            out.insert(key, Value::String(val));
                        }
                    }
                }
            }
        }
        out
    }
}

/// `ordlookup.ordLookup` for a DLL in the table.
fn ord_name(tab: &[(u16, &str)], o: u16) -> Vec<u8> {
    match tab.binary_search_by_key(&o, |(k, _)| *k) {
        Ok(i) => tab[i].1.as_bytes().to_vec(),
        Err(_) => format!("ord{o}").into_bytes(),
    }
}

/// `pefile.PE(data=...)`: the header and section parse, then `full_load`.
fn load(data: &[u8]) -> Result<Pe<'_>, NotInRust> {
    let len = data.len();
    if len < 64 || u16_at(data, 0) != 0x5A4D {
        return Err(NotInRust);
    }
    let nt = u32_at(data, 0x3C) as usize;
    // NT signature, file header (20 bytes) and the 2-byte magic must be in the file.
    if nt > len || len - nt < 4 + 20 || u32_at(data, nt) != 0x0000_4550 {
        return Err(NotInRust);
    }
    let fh = nt + 4;
    let n_sections = u16_at(data, fh + 2) as usize;
    let size_of_opt = u16_at(data, fh + 16);
    let opt = fh + 20;
    let sections_off = opt + size_of_opt as usize;
    if len < opt + 2 {
        return Err(NotInRust);
    }
    let plus = match u16_at(data, opt) {
        0x10b => false,
        0x20b => true,
        _ => return Err(NotInRust),
    };
    let opt_size = if plus { 112 } else { 96 };
    if len - opt < opt_size {
        return Err(NotInRust); // pefile pads a short optional header
    }
    let o = &data[opt..opt + opt_size];
    let (image_base, sa, fa, n_rva) = if plus {
        (u64_at(o, 24), u32_at(o, 32), u32_at(o, 36), u32_at(o, 108))
    } else {
        (
            u32_at(o, 28) as u64,
            u32_at(o, 32),
            u32_at(o, 36),
            u32_at(o, 92),
        )
    };

    // DATA_DIRECTORY
    let mut dirs = Vec::new();
    let mut off = opt + opt_size;
    for _ in 0..(n_rva & 0x7FFF_FFFF) {
        if len == off {
            break;
        }
        let mut e = [0u8; 8];
        let avail = py_slice(data, off as I, Some(off as I + 8));
        e[..avail.len()].copy_from_slice(avail);
        if dirs.len() >= 16 {
            break; // DIRECTORY_ENTRY[i] KeyError
        }
        dirs.push((u32_at(&e, 0), u32_at(&e, 4)));
        off += 8;
        if off >= opt + opt_size + 8 * 16 {
            break;
        }
    }

    // parse_sections
    let mut sections: Vec<Section> = Vec::new();
    for i in 0..n_sections {
        if i >= MAX_SECTIONS {
            break;
        }
        let so = sections_off + 40 * i;
        let sd = py_slice(data, so as I, Some(so as I + 40));
        if sd.len() == 40 && sd.iter().all(|&b| b == 0) {
            break;
        }
        if sd.is_empty() {
            break;
        }
        if sd.len() < 40 {
            return Err(NotInRust); // pefile raises PEFormatError: not a PE in Python
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(&sd[..8]);
        let (vsize, va, srd, ptr, ch) = (
            u32_at(sd, 8),
            u32_at(sd, 12),
            u32_at(sd, 16),
            u32_at(sd, 20),
            u32_at(sd, 36),
        );
        let mut errors = 0;
        if srd as I + ptr as I > len as I {
            errors += 1;
        }
        if (ptr & !0x1FF) as usize > len {
            errors += 1;
        }
        if vsize > 0x1000_0000 {
            errors += 1;
        }
        if adjust_section_alignment(va, sa, fa) > 0x1000_0000 {
            errors += 1;
        }
        if fa != 0 && ptr % fa != 0 {
            errors += 1;
        }
        if errors >= 3 {
            break;
        }
        if ch & SCN_MEM_WRITE != 0 && ch & SCN_MEM_EXECUTE != 0 {
            let trimmed: &[u8] = {
                let end = name.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
                &name[..end]
            };
            if trimmed == b"PAGE" {
                return Err(NotInRust); // pefile calls is_driver() here
            }
        }
        let mut ptr_adj = (ptr & !0x1FF) as I;
        if sa < 0x1000 && ptr == va {
            ptr_adj = va as I;
        }
        sections.push(Section {
            name,
            vsize,
            va,
            srd,
            ptr,
            ch,
            ptr_adj,
            va_adj: adjust_section_alignment(va, sa, fa),
            lo: 0,
            hi: 0,
        });
    }
    sections.sort_by_key(|s| s.va); // stable, as Python's sort
    let next_va: Vec<Option<u32>> = (0..sections.len())
        .map(|i| sections.get(i + 1).map(|s| s.va))
        .collect();
    for (s, next) in sections.iter_mut().zip(next_va) {
        let mut size: I = if len as I - s.ptr_adj < s.srd as I {
            s.vsize as I
        } else {
            s.srd.max(s.vsize) as I
        };
        if let Some(nv) = next {
            if nv > s.va && s.va_adj + size > nv as I {
                size = nv as I - s.va_adj;
            }
        }
        s.lo = s.va_adj;
        s.hi = s.va_adj + size;
    }
    // Overlapping sections: the section cache of pefile would matter.
    let mut ranges: Vec<(I, I)> = sections
        .iter()
        .filter(|s| s.hi > s.lo)
        .map(|s| (s.lo, s.hi))
        .collect();
    ranges.sort();
    if ranges.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(NotInRust);
    }

    let sec_end = if n_sections > 0 && !sections.is_empty() {
        sections_off + 40 * n_sections
    } else {
        sections_off
    };
    let lowest = sections
        .iter()
        .filter(|s| s.ptr > 0)
        .map(|s| (s.ptr & !0x1FF) as usize)
        .min();
    let header_end = match lowest {
        Some(l) if l != 0 && l >= sec_end => l,
        _ => sec_end,
    };

    let mut pe = Pe {
        data,
        header_len: header_end.min(len),
        sections,
        plus,
        image_base,
        opt_off: opt,
        size_of_opt,
        dirs,
        import_symbols: 0,
        res_entries: 0,
        file_info: Vec::new(),
        imports: Vec::new(),
        resources: None,
        tls_callbacks: None,
        steps: 0,
    };
    pe.parse_data_directories()?;
    pe.rich_ok()?;
    Ok(pe)
}

/// `pescan.analyze_pe` with pefile installed: `(hits, details)`, or `None` if the
/// file needs the Python scanner.
pub fn analyze_pe(data: &[u8], head: &[u8]) -> Option<(Vec<Hit>, Map<String, Value>)> {
    let mut hits: Vec<Hit> = Vec::new();
    let mut det = Map::new();
    let has = |n: &[u8]| memchr::memmem::find(head, n).is_some();
    if has(b"UPX0") && has(b"UPX1") {
        hits.push((15, "Packed with UPX".into()));
    }
    let pe = load(data).ok()?;

    // sections
    let mut high_entropy = false;
    let mut odd: Vec<String> = Vec::new();
    for s in &pe.sections {
        let end = s.name.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
        let name = lossy(&s.name[..end]);
        let ent = entropy_h(pe.sec_data(s, None, None));
        if ent > HIGH_ENTROPY && s.srd > 1024 {
            high_entropy = true;
            hits.push((15, format!("High-entropy section {name} ({ent:.2})")));
        }
        if s.ch & SCN_MEM_EXECUTE != 0 && s.ch & SCN_MEM_WRITE != 0 {
            hits.push((15, format!("Section {name} is writable and executable")));
        }
        let low = name.to_lowercase();
        if !STANDARD_SECTIONS.contains(&low.as_str())
            && ![".text", ".data", ".rdata"]
                .iter()
                .any(|p| low.starts_with(p))
        {
            odd.push(name);
        }
    }
    if !odd.is_empty() {
        hits.push((
            (5 * odd.len() as i64).min(15),
            format!(
                "Non-standard section names: {}",
                odd[..odd.len().min(5)].join(", ")
            ),
        ));
    }

    // imports
    let mut n_imports = 0;
    let mut dlls: HashSet<String> = HashSet::new();
    let mut bad: Vec<&str> = Vec::new();
    for e in &pe.imports {
        dlls.insert(lossy(&e.dll).to_lowercase());
        for imp in &e.imports {
            n_imports += 1;
            if let Some(n) = &imp.name {
                if let Some(s) = SUSPICIOUS_IMPORTS
                    .iter()
                    .find(|s| s.as_bytes() == n.as_slice())
                {
                    if !bad.contains(s) {
                        bad.push(s);
                    }
                }
            }
        }
    }
    if !bad.is_empty() {
        bad.sort();
        hits.push((
            (10 * bad.len() as i64).min(40),
            format!("Suspicious imports: {}", bad.join(", ")),
        ));
    }
    det.insert("import_count".into(), n_imports.into());
    let dotnet = dlls.contains("mscoree.dll");
    if n_imports <= 5
        && (high_entropy || py_entropy(&data[..data.len().min(1 << 20)]) > HIGH_ENTROPY)
        && !dotnet
    {
        hits.push((
            20,
            format!("Very few imports ({n_imports}) with high entropy (packed)"),
        ));
    }
    det.insert("imphash".into(), pe.imphash().into());

    // Authenticode: only checks that a certificate table exists. It does NOT verify it.
    let sec_dir = pe.dirs.get(4).copied();
    let signed = sec_dir.is_some_and(|(va, size)| va != 0 && size != 0);
    det.insert(
        "authenticode".into(),
        if signed {
            "present (not verified)"
        } else {
            "absent"
        }
        .into(),
    );

    // overlay
    if let Some(ov) = pe.overlay_start() {
        let len = data.len() as I;
        if ov < len {
            let mut overlay = py_slice(data, ov, Some(ov + (8 << 20)));
            if signed {
                let keep = (sec_dir.unwrap().0 as I - ov).max(0);
                overlay = py_slice(overlay, 0, Some(keep));
            }
            det.insert("overlay_size".into(), ((len - ov).max(0) as u64).into());
            if overlay.len() > 4096 && py_entropy(overlay) > HIGH_ENTROPY {
                hits.push((
                    15,
                    format!("High-entropy overlay ({} bytes)", overlay.len()),
                ));
            }
            if let Some(pos) = embedded_pe(overlay) {
                hits.push((
                    25,
                    format!("Embedded PE file in overlay (offset {})", ov + pos as I),
                ));
            }
        }
    }

    if pe.resource_has_pe() {
        hits.push((25, "Embedded PE file in resources".into()));
    }

    let vi = pe.version_info();
    if !vi.is_empty() {
        det.insert("version_info".into(), Value::Object(vi));
    }

    // TLS callbacks
    if let Some(cb) = pe.tls_callbacks.filter(|&cb| cb != 0) {
        let rva = cb as I - pe.image_base as I;
        let ptr = if pe.plus {
            pe.get_data(rva, None)
                .ok()
                .filter(|d| d.len() >= 8)
                .map(|d| u64_at(d, 0))
        } else {
            pe.get_data(rva, Some(4))
                .ok()
                .filter(|d| d.len() >= 4)
                .map(|d| u32_at(d, 0) as u64)
        };
        if ptr.unwrap_or(0) != 0 {
            hits.push((
                10,
                "TLS callbacks present (run before the entry point)".into(),
            ));
            det.insert("tls_callbacks".into(), true.into());
        }
    }

    if !signed && hits.iter().any(|(p, _)| *p >= 15) {
        hits.push((5, "No Authenticode signature".into()));
    }
    Some((hits, det))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_slices() {
        let b = b"0123456789";
        assert_eq!(py_slice(b, -3, None), b"789");
        assert_eq!(py_slice(b, -3, Some(1)), b"");
        assert_eq!(py_slice(b, 2, Some(-5)), b"234");
        assert_eq!(py_slice(b, -20, Some(2)), b"01");
        assert_eq!(py_slice(b, 12, Some(20)), b"");
    }

    #[test]
    fn alignment_helpers() {
        assert_eq!(dword_align(5, 0x1001), 0x1008 - 0x1000);
        assert_eq!(adjust_section_alignment(0x1234, 0x1000, 0x200), 0x1000);
        assert_eq!(adjust_section_alignment(0x1234, 0x200, 0x200), 0x1200);
        assert_eq!(adjust_section_alignment(0x2000, 0x1000, 0x200), 0x2000);
    }

    #[test]
    fn not_a_pe() {
        assert!(analyze_pe(b"MZ", b"MZ").is_none());
        let mut d = vec![0u8; 0x200];
        d[0] = b'M';
        d[1] = b'Z';
        d[0x3C] = 0x80;
        assert!(analyze_pe(&d, &d).is_none());
    }
}
