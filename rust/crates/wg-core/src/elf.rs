//! Static ELF analysis, the same as `waregone/detect/elfscan.py::analyze_elf`.
//!
//! Python reads the structure with pyelftools 0.33. A file that pyelftools cannot read
//! gives "Malformed ELF" there, and the checks after the error do not run. To give the
//! same points, this parser follows pyelftools: the same reads, the same validation of
//! section links and sizes, and the same order. Nothing here runs the file.

use crate::heuristics::{names, py_entropy, BytesRegex};
use serde_json::{json, Map, Value};
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub type Hit = (i64, String);

const HIGH_ENTROPY: f64 = 7.2;
const HOOK_SYMBOLS: [&str; 11] = [
    "readdir",
    "readdir64",
    "fopen",
    "fopen64",
    "getdents",
    "getdents64",
    "accept",
    "pam_authenticate",
    "pam_get_authtok",
    "unlink",
    "stat",
];

struct Tables {
    strings: Vec<(BytesRegex, i64, String)>,
    persist: Vec<BytesRegex>,
    tracer: Vec<u8>,
    upx: Vec<Vec<u8>>,
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let tsv = crate::embedded::patterns_tsv();
    let rows = |t: &str| -> Vec<(i64, String, String)> {
        tsv.lines()
            .filter_map(|l| {
                let mut f = l.splitn(4, '\t');
                let (tt, p, why, rx) = (f.next()?, f.next()?, f.next()?, f.next()?);
                (tt == t).then(|| (p.parse().unwrap_or(0), why.to_string(), rx.to_string()))
            })
            .collect()
    };
    let markers = names("marker");
    Tables {
        strings: rows("elfstr")
            .into_iter()
            .map(|(p, why, rx)| (BytesRegex::new(&rx).expect("valid pattern"), p, why))
            .collect(),
        persist: rows("elfpersist")
            .into_iter()
            .map(|(_, _, rx)| BytesRegex::new(&rx).expect("valid pattern"))
            .collect(),
        tracer: markers[0].clone().into_bytes(),
        upx: markers[1..3]
            .iter()
            .map(|m| m.clone().into_bytes())
            .collect(),
    }
});

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Analyse an ELF file. `data` is the whole file, `head` its first 4 MiB (the strings
/// are searched there, as in Python). Returns the hits and the details for `Finding`.
pub fn analyze_elf(data: &[u8], head: &[u8]) -> (Vec<Hit>, Map<String, Value>) {
    let t = &*TABLES;
    let mut hits: Vec<Hit> = Vec::new();
    let mut details = Map::new();
    let first = &head[..head.len().min(4096)];
    if t.upx.iter().any(|m| contains(first, m)) {
        hits.push((20, "Packed with UPX (ELF)".into()));
        details.insert("upx".into(), json!(true));
    }
    for (rx, pts, why) in &t.strings {
        if rx.is_match(head) {
            hits.push((*pts, why.clone()));
        }
    }
    let persist = t.persist.iter().filter(|rx| rx.is_match(head)).count() as i64;
    if persist > 0 {
        hits.push((
            (10 * persist).min(25),
            format!("Persistence paths in binary ({persist}): cron/systemd/rc"),
        ));
    }
    if let Err(e) = structure(data, head, &mut hits, &mut details) {
        hits.push((10, "Malformed ELF".into()));
        details.insert(
            "elf_error".into(),
            json!(e.chars().take(100).collect::<String>()),
        );
    }
    (hits, details)
}

type R<T> = Result<T, String>;

// Section types (pyelftools names in comments).
const SHT_NULL: u32 = 0;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_HASH: u32 = 5;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_RELR: u32 = 19;
const SHT_SUNW_LDYNSYM: u32 = 0x6fff_fff3;
const SHT_GNU_HASH: u32 = 0x6fff_fff6;
const SHT_SUNW_SYMINFO: u32 = 0x6fff_fffc;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const SHT_ATTRIBUTES: u32 = 0x7000_0003; // ARM and RISC-V only
const EM_ARM: u16 = 40;
const EM_RISCV: u16 = 243;
const SHF_COMPRESSED: u64 = 0x800;
const PT_INTERP: u32 = 3;

/// Python seeks raise OverflowError above this offset.
const MAX_POS: u128 = i64::MAX as u128;

#[derive(Clone, Copy)]
struct Shdr {
    name: u32,
    typ: u32,
    flags: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    entsize: u64,
}

struct Section {
    h: Shdr,
    name: String,
    /// (ch_type, ch_size) of a compressed section.
    chdr: Option<(u32, u64)>,
}

struct Elf<'a> {
    d: &'a [u8],
    le: bool,
    is64: bool,
    e_type: u16,
    e_machine: u16,
    e_phoff: u64,
    e_shoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
    shstrtab: OnceCell<R<Shdr>>,
}

impl<'a> Elf<'a> {
    fn parse(d: &'a [u8]) -> R<Self> {
        let is64 = match d.get(4) {
            Some(1) => false,
            Some(2) => true,
            other => return Err(format!("Invalid EI_CLASS {other:?}")),
        };
        let le = match d.get(5) {
            Some(1) => true,
            Some(2) => false,
            other => return Err(format!("Invalid EI_DATA {other:?}")),
        };
        let mut e = Elf {
            d,
            le,
            is64,
            e_type: 0,
            e_machine: 0,
            e_phoff: 0,
            e_shoff: 0,
            e_phentsize: 0,
            e_phnum: 0,
            e_shentsize: 0,
            e_shnum: 0,
            e_shstrndx: 0,
            shstrtab: OnceCell::new(),
        };
        let h = e.need(0, if is64 { 64 } else { 52 })?;
        e.e_type = e.u16(&h[16..]);
        e.e_machine = e.u16(&h[18..]);
        let rest = if is64 {
            e.e_phoff = e.u64(&h[32..]);
            e.e_shoff = e.u64(&h[40..]);
            &h[52..]
        } else {
            e.e_phoff = e.u32(&h[28..]) as u64;
            e.e_shoff = e.u32(&h[32..]) as u64;
            &h[40..]
        };
        // e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
        e.e_phentsize = e.u16(&rest[2..]);
        e.e_phnum = e.u16(&rest[4..]);
        e.e_shentsize = e.u16(&rest[6..]);
        e.e_shnum = e.u16(&rest[8..]);
        e.e_shstrndx = e.u16(&rest[10..]);
        Ok(e)
    }

    fn u16(&self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        }
    }
    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }
    fn u64(&self, b: &[u8]) -> u64 {
        let a: [u8; 8] = b[..8].try_into().unwrap();
        if self.le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        }
    }
    fn wsize(&self) -> u128 {
        if self.is64 {
            8
        } else {
            4
        }
    }

    /// `n` bytes at `pos`, or an error (a short read is an error for a struct).
    fn need(&self, pos: u128, n: u128) -> R<&'a [u8]> {
        if pos > MAX_POS {
            return Err("seek offset too large".into());
        }
        let len = self.d.len() as u128;
        if pos + n > len {
            return Err(format!("short read at offset {pos}"));
        }
        Ok(&self.d[pos as usize..(pos + n) as usize])
    }
    /// Up to `n` bytes at `pos` (a plain `stream.read`: short reads are fine).
    fn upto(&self, pos: u128, n: u128) -> R<&'a [u8]> {
        if pos > MAX_POS {
            return Err("seek offset too large".into());
        }
        let len = self.d.len() as u128;
        let s = pos.min(len);
        Ok(&self.d[s as usize..(pos.saturating_add(n)).min(len) as usize])
    }

    fn shdr_size(&self) -> u128 {
        if self.is64 {
            64
        } else {
            40
        }
    }

    fn section_header(&self, n: u128) -> R<Shdr> {
        let sz = self.shdr_size();
        if self.e_shoff > 0 && (self.e_shentsize as u128) < sz {
            return Err(format!("Too small e_shentsize: {}", self.e_shentsize));
        }
        let pos = self.e_shoff as u128 + n * self.e_shentsize as u128;
        if pos > self.d.len() as u128 {
            return Err(format!("Reading section {n} at offset {pos} past EOF"));
        }
        let b = self.need(pos, sz)?;
        Ok(if self.is64 {
            Shdr {
                name: self.u32(b),
                typ: self.u32(&b[4..]),
                flags: self.u64(&b[8..]),
                offset: self.u64(&b[24..]),
                size: self.u64(&b[32..]),
                link: self.u32(&b[40..]),
                info: self.u32(&b[44..]),
                entsize: self.u64(&b[56..]),
            }
        } else {
            Shdr {
                name: self.u32(b),
                typ: self.u32(&b[4..]),
                flags: self.u32(&b[8..]) as u64,
                offset: self.u32(&b[16..]) as u64,
                size: self.u32(&b[20..]) as u64,
                link: self.u32(&b[24..]),
                info: self.u32(&b[28..]),
                entsize: self.u32(&b[36..]) as u64,
            }
        })
    }

    fn num_sections(&self) -> R<u128> {
        if self.e_shoff == 0 {
            return Ok(0);
        }
        if self.e_shnum == 0 {
            return Ok(self.section_header(0)?.size as u128);
        }
        Ok(self.e_shnum as u128)
    }

    fn shstrtab(&self) -> R<Shdr> {
        self.shstrtab
            .get_or_init(|| {
                let idx = if self.e_shstrndx != 0xffff {
                    self.e_shstrndx as u128
                } else {
                    self.section_header(0)?.link as u128
                };
                self.section_header(idx)
                    .map_err(|_| "String Table not found".to_string())
            })
            .clone()
    }

    /// A NUL-terminated string at `table + off` ("" if there is no NUL before the end).
    fn string(&self, table: u64, off: u64) -> R<String> {
        let pos = table as u128 + off as u128;
        let rest = self.upto(pos, u128::MAX)?;
        Ok(match rest.iter().position(|&b| b == 0) {
            Some(end) => String::from_utf8_lossy(&rest[..end]).into_owned(),
            None => String::new(),
        })
    }

    fn get_section(&self, n: u128) -> R<Section> {
        let h = self.section_header(n)?;
        self.make_section(h)
    }

    fn linked_strtab(&self, n: u32) -> R<Section> {
        let h = self.section_header(n as u128)?;
        if h.typ != SHT_STRTAB {
            return Err(format!("section {n} is not SHT_STRTAB"));
        }
        self.make_section(h)
    }

    fn linked_symtab(&self, n: u32) -> R<Section> {
        let h = self.section_header(n as u128)?;
        if h.typ != SHT_SYMTAB && h.typ != SHT_DYNSYM {
            return Err(format!("section {n} is not SHT_SYMTAB/SHT_DYNSYM"));
        }
        self.make_section(h)
    }

    /// `Section.__init__`: a compressed section has its header read at once.
    fn init(&self, h: Shdr, name: String) -> R<Section> {
        let chdr = if h.flags & SHF_COMPRESSED != 0 {
            let b = self.need(h.offset as u128, if self.is64 { 24 } else { 12 })?;
            let ch_type = self.u32(b);
            let ch_size = if self.is64 {
                self.u64(&b[8..])
            } else {
                self.u32(&b[4..]) as u64
            };
            Some((ch_type, ch_size))
        } else {
            None
        };
        Ok(Section { h, name, chdr })
    }

    /// `ELFFile._make_section`, with the checks the section classes do when made.
    fn make_section(&self, h: Shdr) -> R<Section> {
        let name = self.string(self.shstrtab()?.offset, h.name as u64)?;
        let w = self.wsize();
        match h.typ {
            SHT_SYMTAB | SHT_DYNSYM | SHT_SUNW_LDYNSYM => {
                self.linked_strtab(h.link)?;
                let s = self.init(h, name)?;
                if h.entsize == 0 {
                    return Err("Expected entry size of symbol section to be > 0".into());
                }
                if !h.size.is_multiple_of(h.entsize) {
                    return Err("Expected section size to be a multiple of entry size".into());
                }
                Ok(s)
            }
            SHT_SUNW_SYMINFO | SHT_GNU_VERSYM => {
                self.linked_symtab(h.link)?;
                self.init(h, name)
            }
            SHT_GNU_VERNEED | SHT_GNU_VERDEF => {
                self.linked_strtab(h.link)?;
                self.init(h, name)
            }
            SHT_REL | SHT_RELA => {
                let s = self.init(h, name)?;
                let want = match (h.typ == SHT_RELA, self.is64) {
                    (false, false) => 8,
                    (true, false) => 12,
                    (false, true) => 16,
                    (true, true) => 24,
                };
                if h.entsize != want {
                    return Err(format!(
                        "Expected sh_entsize of relocation section to be {want}"
                    ));
                }
                Ok(s)
            }
            SHT_RELR => {
                let s = self.init(h, name)?;
                if h.entsize as u128 != w {
                    return Err(format!("Expected RELR entry size to be {w}"));
                }
                Ok(s)
            }
            SHT_DYNAMIC => {
                let s = self.init(h, name)?;
                let lh = self.section_header(h.link as u128)?;
                if ![SHT_STRTAB, SHT_NOBITS, SHT_NULL].contains(&lh.typ) {
                    return Err("Unexpected section type for the dynamic string table".into());
                }
                self.make_section(lh)?;
                Ok(s)
            }
            SHT_HASH => {
                self.linked_symtab(h.link)?;
                let s = self.init(h, name)?;
                if h.size != 0 {
                    let b = self.need(h.offset as u128, 8)?;
                    let (nb, nc) = (self.u32(b) as u128, self.u32(&b[4..]) as u128);
                    self.need(h.offset as u128 + 8, 4 * (nb + nc))?;
                }
                Ok(s)
            }
            SHT_GNU_HASH => {
                self.linked_symtab(h.link)?;
                let s = self.init(h, name)?;
                let b = self.need(h.offset as u128, 16)?;
                let (nb, bloom) = (self.u32(b) as u128, self.u32(&b[8..]) as u128);
                self.need(h.offset as u128 + 16, bloom * w + 4 * nb)?;
                Ok(s)
            }
            SHT_ATTRIBUTES if self.e_machine == EM_ARM || self.e_machine == EM_RISCV => {
                let s = self.init(h, name)?;
                if self.need(h.offset as u128, 1)?[0] != b'A' {
                    return Err("Unknown attributes version, expecting 'A'.".into());
                }
                Ok(s)
            }
            _ => {
                let _ = SHT_PROGBITS; // .stab sections need no check when made
                self.init(h, name)
            }
        }
    }

    /// `Section.data()` for a section with data (not NOBITS).
    fn data(&self, s: &Section) -> R<Vec<u8>> {
        match s.chdr {
            None => Ok(self.upto(s.h.offset as u128, s.h.size as u128)?.to_vec()),
            Some((1, size)) => {
                // ELFCOMPRESS_ZLIB
                let hdr: u128 = if self.is64 { 24 } else { 12 };
                let start = s.h.offset as u128 + hdr;
                let n = (s.h.size as u128).checked_sub(hdr).unwrap_or(u128::MAX);
                let comp = self.upto(start, n)?;
                let out = inflate(comp, size)?;
                if out.len() as u64 != size {
                    return Err(format!(
                        "Decompressed data is {} bytes long, should be {size} bytes long",
                        out.len()
                    ));
                }
                Ok(out)
            }
            Some((t, _)) => Err(format!("Unknown compression type: {t:#x}")),
        }
    }

    fn phdr_type(&self, i: u128) -> R<u32> {
        let sz: u128 = if self.is64 { 56 } else { 32 };
        if self.e_phoff > 0 && (self.e_phentsize as u128) < sz {
            return Err(format!("Too small e_phentsize: {}", self.e_phentsize));
        }
        let pos = self.e_phoff as u128 + i * self.e_phentsize as u128;
        Ok(self.u32(self.need(pos, sz)?))
    }

    fn num_segments(&self) -> R<u128> {
        if self.e_phnum < 0xffff {
            Ok(self.e_phnum as u128)
        } else {
            Ok(self.get_section(0)?.h.info as u128)
        }
    }
}

/// zlib-decompress at most `max` bytes, like `zlib.decompressobj().decompress(d, max)`
/// (max 0 means no limit).
fn inflate(d: &[u8], max: u64) -> R<Vec<u8>> {
    use flate2::{Decompress, FlushDecompress, Status};
    let limit = if max == 0 {
        usize::MAX
    } else {
        max.min(64 << 20) as usize
    };
    let mut z = Decompress::new(true);
    let mut out: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    while out.len() < limit {
        let room = (limit - out.len()).min(buf.len());
        let (in0, out0) = (z.total_in(), z.total_out());
        let st = z
            .decompress(&d[in0 as usize..], &mut buf[..room], FlushDecompress::None)
            .map_err(|e| format!("Error -3 while decompressing data: {e}"))?;
        let made = (z.total_out() - out0) as usize;
        out.extend_from_slice(&buf[..made]);
        if st == Status::StreamEnd || (z.total_in() == in0 && made == 0) {
            break;
        }
    }
    Ok(out)
}

/// The structure checks (the `try:` block of `analyze_elf`).
fn structure(
    data: &[u8],
    head: &[u8],
    hits: &mut Vec<Hit>,
    details: &mut Map<String, Value>,
) -> R<()> {
    let elf = Elf::parse(data)?;
    let etype = elf.e_type;
    details.insert(
        "elf_type".into(),
        match etype {
            0 => json!("ET_NONE"),
            1 => json!("ET_REL"),
            2 => json!("ET_EXEC"),
            3 => json!("ET_DYN"),
            4 => json!("ET_CORE"),
            0xff00 => json!("ET_LOPROC"),
            0xffff => json!("ET_HIPROC"),
            n => json!(n),
        },
    );

    // The section name map (get_section_by_name builds it from all sections).
    let mut names_by_index: Vec<String> = Vec::new();
    for i in 0..elf.num_sections()? {
        names_by_index.push(elf.get_section(i)?.name);
    }
    let last_index = |n: &str| names_by_index.iter().rposition(|x| x == n);

    // Dynamic symbols: imported (undefined) and defined names.
    let mut imported: BTreeSet<String> = BTreeSet::new();
    let mut defined: BTreeSet<String> = BTreeSet::new();
    if let Some(i) = last_index(".dynsym") {
        let sec = elf.get_section(i as u128)?;
        if [SHT_SYMTAB, SHT_DYNSYM, SHT_SUNW_LDYNSYM].contains(&sec.h.typ) {
            let strtab = elf.section_header(sec.h.link as u128)?;
            let sym_size: u128 = if elf.is64 { 24 } else { 16 };
            for n in 0..(sec.h.size / sec.h.entsize) as u128 {
                let b = elf.need(sec.h.offset as u128 + n * sec.h.entsize as u128, sym_size)?;
                let st_name = elf.u32(b);
                let shndx = elf.u16(if elf.is64 { &b[6..] } else { &b[14..] });
                let name = elf.string(strtab.offset, st_name as u64)?;
                if name.is_empty() {
                    continue;
                }
                if shndx == 0 {
                    imported.insert(name);
                } else {
                    defined.insert(name);
                }
            }
        }
    }

    let no_sections = elf.e_shnum == 0;
    if no_sections {
        hits.push((10, "ELF has no section headers (stripped or packed)".into()));
    }

    let mut n_high = 0u32;
    for i in 0..elf.num_sections()? {
        let sec = elf.get_section(i)?;
        let h = sec.h;
        if h.typ == SHT_NOBITS || h.typ == SHT_NULL || h.size < 4096 {
            continue;
        }
        if sec.name.starts_with(".debug") || sec.name.starts_with(".zdebug") {
            continue;
        }
        if h.size > 32 << 20 {
            continue;
        }
        let ent = py_entropy(&elf.data(&sec)?);
        if ent > HIGH_ENTROPY {
            n_high += 1;
            if n_high <= 2 {
                let label = if sec.name.is_empty() { "?" } else { &sec.name };
                hits.push((15, format!("High-entropy ELF section {label} ({ent:.2})")));
            }
        }
    }
    details.insert("high_entropy_sections".into(), json!(n_high));

    let mut has_interp = false;
    for i in 0..elf.num_segments()? {
        if elf.phdr_type(i)? == PT_INTERP {
            has_interp = true;
            break;
        }
    }
    let has_symtab = last_index(".symtab").is_some();
    if (etype == 2 || etype == 3)
        && !has_interp
        && imported.is_empty()
        && !has_symtab
        && !no_sections
    {
        hits.push((10, "Statically linked and stripped".into()));
        details.insert("static_stripped".into(), json!(true));
    }

    if imported.contains("ptrace") {
        if contains(head, &TABLES.tracer) {
            hits.push((10, "Anti-debug: imports ptrace and reads TracerPid".into()));
        } else {
            hits.push((5, "Imports ptrace".into()));
        }
    }
    let hooks: Vec<&str> = HOOK_SYMBOLS
        .iter()
        .copied()
        .filter(|s| defined.contains(*s))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if etype == 3 && imported.contains("dlsym") && !hooks.is_empty() {
        let shown: Vec<&str> = hooks.iter().take(5).copied().collect();
        hits.push((
            20,
            format!(
                "Possible LD_PRELOAD hook library: exports {}",
                shown.join(", ")
            ),
        ));
    }
    if ["socket", "connect", "dup2", "execve"]
        .iter()
        .all(|s| imported.contains(*s))
    {
        hits.push((
            20,
            "Reverse shell pattern (imports socket, connect, dup2, execve)".into(),
        ));
    }
    Ok(())
}
