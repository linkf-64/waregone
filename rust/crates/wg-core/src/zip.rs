//! ZIP reading that follows CPython 3.12 `zipfile` step by step.
//!
//! The Python scanner (`waregone/detect/archives.py`) reads archives with `zipfile`.
//! Rust must accept and refuse the same files and give the same member data, also for
//! damaged files. So this module copies the `zipfile` logic, including its odd parts:
//! the "concat" offset for data in front of the archive, the zip64 records, the
//! overlapped-entry check, and the exact chunked read loop of `ZipExtFile` (it decides
//! where a damaged deflate stream fails). Python integers are unbounded: sizes use i128.
//!
//! Stored and deflate members are read here. Members compressed with bzip2 or LZMA
//! give [`ReadError::NotInRust`]: the caller marks the file for the Python scanner.

use flate2::{Crc, Decompress, FlushDecompress, Status};
use std::collections::HashMap;

const SIZE_END_CENT_DIR: usize = 22;
const SIZE_END_CENT_DIR64_LOCATOR: i128 = 20;
const SIZE_END_CENT_DIR64: i128 = 56;
const SIZE_CENTRAL_DIR: usize = 46;
const SIZE_FILE_HEADER: usize = 30;
const ZIP_MAX_COMMENT: usize = (1 << 16) - 1;
const MAX_EXTRACT_VERSION: u8 = 63;
const MIN_READ_SIZE: i128 = 4096;
const MAX_N: i128 = (1 << 31) - 1;
/// Output limit of one decompress call in [`Archive::read_all`] (Python has none; this
/// only protects memory against deflate bombs in small members).
const READ_ALL_CAP: i128 = 64 << 20;

const MASK_ENCRYPTED: u16 = 1;
const MASK_COMPRESSED_PATCH: u16 = 1 << 5;
const MASK_STRONG_ENCRYPTION: u16 = 1 << 6;
const MASK_UTF_FILENAME: u16 = 1 << 11;

const STORED: u16 = 0;
const DEFLATED: u16 = 8;
const BZIP2: u16 = 12;
const LZMA: u16 = 14;

/// Why the archive could not be opened.
#[derive(Debug, Clone, PartialEq)]
pub enum OpenError {
    /// `zipfile.BadZipFile` (the scanner reports "bad zip").
    Bad,
    /// Another exception; the text is `str(e)` in Python.
    Other(String),
}

/// Why a member could not be read.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadError {
    /// Python raises an exception (the scanner then uses empty data).
    Failed,
    /// bzip2 or LZMA: Python can read it, Rust cannot yet.
    NotInRust,
}

/// One central directory entry (`zipfile.ZipInfo`).
#[derive(Debug, Clone)]
pub struct Info {
    /// The name after `_sanitize_filename` (or from the 0x7075 extra field).
    pub filename: String,
    orig_filename: String,
    pub flag_bits: u16,
    pub compress_type: u16,
    crc: u32,
    pub compress_size: i128,
    pub file_size: i128,
    header_offset: i128,
    end_offset: i128,
}

impl Info {
    pub fn is_dir(&self) -> bool {
        self.filename.ends_with('/') || (cfg!(windows) && self.filename.ends_with('\\'))
    }
}

pub struct Archive<'a> {
    data: &'a [u8],
    pub infos: Vec<Info>,
    /// `NameToInfo`: the last entry with a name wins.
    by_name: HashMap<String, usize>,
}

/// A file object over the data, like `io.BytesIO`.
struct Cursor<'a> {
    data: &'a [u8],
    pos: i128,
}

impl<'a> Cursor<'a> {
    fn len(&self) -> i128 {
        self.data.len() as i128
    }
    /// `BytesIO.read(n)`: short at the end, empty past the end.
    fn read(&mut self, n: i128) -> &'a [u8] {
        let len = self.len();
        if self.pos >= len || n <= 0 {
            return &[];
        }
        let end = (self.pos + n).min(len);
        let s = &self.data[self.pos as usize..end as usize];
        self.pos = end;
        s
    }
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

const CP437_HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

fn cp437(b: &[u8]) -> String {
    let high: Vec<char> = CP437_HIGH.chars().collect();
    b.iter()
        .map(|&c| {
            if c < 0x80 {
                c as char
            } else {
                high[(c - 0x80) as usize]
            }
        })
        .collect()
}

/// `bytes.decode("utf-8")`. The error text is the `str()` of Python's UnicodeDecodeError.
pub fn utf8_strict(b: &[u8]) -> Result<String, String> {
    match std::str::from_utf8(b) {
        Ok(s) => Ok(s.to_string()),
        Err(e) => {
            let start = e.valid_up_to();
            let (len, reason) = match e.error_len() {
                None => (b.len() - start, "unexpected end of data"),
                Some(n) => {
                    let first = b[start];
                    let valid_start = matches!(first, 0xC2..=0xF4);
                    let reason = if valid_start {
                        "invalid continuation byte"
                    } else {
                        "invalid start byte"
                    };
                    (n, reason)
                }
            };
            Err(if len == 1 {
                format!(
                    "'utf-8' codec can't decode byte 0x{:02x} in position {start}: {reason}",
                    b[start]
                )
            } else {
                format!(
                    "'utf-8' codec can't decode bytes in position {}-{}: {reason}",
                    start,
                    start + len - 1
                )
            })
        }
    }
}

fn decode_name(b: &[u8], flags: u16) -> Result<String, String> {
    if flags & MASK_UTF_FILENAME != 0 {
        utf8_strict(b)
    } else {
        Ok(cp437(b))
    }
}

fn sanitize(name: &str) -> String {
    let s = match name.find('\0') {
        Some(i) => &name[..i],
        None => name,
    };
    if cfg!(windows) {
        s.replace('\\', "/")
    } else {
        s.to_string()
    }
}

/// The end of central directory record: (size, offset, location) of the central
/// directory, or None. `_EndRecData` plus `_EndRecData64`.
fn end_rec(data: &[u8]) -> Result<Option<(i128, i128, i128)>, OpenError> {
    let filesize = data.len();
    // No comment: the record is the last 22 bytes.
    if filesize >= SIZE_END_CENT_DIR {
        let rec = &data[filesize - SIZE_END_CENT_DIR..];
        if &rec[..4] == b"PK\x05\x06" && rec[20..] == [0, 0] {
            let loc = (filesize - SIZE_END_CENT_DIR) as i128;
            return end_rec64(data, loc, base_rec(rec, loc)).map(Some);
        }
    }
    // With a comment (or BytesIO.seek clamps to 0 for short data).
    let max_comment_start = filesize.saturating_sub(ZIP_MAX_COMMENT + SIZE_END_CENT_DIR);
    let window = &data[max_comment_start..];
    let Some(start) = rfind(window, b"PK\x05\x06") else {
        return Ok(None);
    };
    let rec = &window[start..window.len().min(start + SIZE_END_CENT_DIR)];
    if rec.len() != SIZE_END_CENT_DIR {
        return Ok(None);
    }
    let loc = (max_comment_start + start) as i128;
    end_rec64(data, loc, base_rec(rec, loc)).map(Some)
}

fn base_rec(rec: &[u8], loc: i128) -> (i128, i128, i128) {
    (u32_at(rec, 12) as i128, u32_at(rec, 16) as i128, loc)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .rev()
        .find(|&i| &hay[i..i + needle.len()] == needle)
}

fn end_rec64(
    data: &[u8],
    offset: i128,
    endrec: (i128, i128, i128),
) -> Result<(i128, i128, i128), OpenError> {
    let mut f = Cursor { data, pos: 0 };
    let mut offset = offset - SIZE_END_CENT_DIR64_LOCATOR;
    if offset < 0 {
        return Ok(endrec);
    }
    f.pos = offset;
    let loc = f.read(SIZE_END_CENT_DIR64_LOCATOR);
    if loc.len() as i128 != SIZE_END_CENT_DIR64_LOCATOR {
        return Err(OpenError::Bad); // OSError -> BadZipFile
    }
    if &loc[..4] != b"PK\x06\x07" {
        return Ok(endrec);
    }
    let (diskno, reloff, disks) = (u32_at(loc, 4), u64_at(loc, 8) as i128, u32_at(loc, 16));
    if diskno != 0 || disks > 1 {
        return Err(OpenError::Bad);
    }
    offset -= SIZE_END_CENT_DIR64;
    if reloff > offset {
        return Err(OpenError::Bad);
    }
    f.pos = reloff;
    let mut extrasz = offset - reloff;
    let mut rec = f.read(SIZE_END_CENT_DIR64);
    if rec.len() as i128 != SIZE_END_CENT_DIR64 {
        return Err(OpenError::Bad);
    }
    if !rec.starts_with(b"PK\x06\x06") && reloff != offset {
        f.pos = offset;
        extrasz = 0;
        rec = f.read(SIZE_END_CENT_DIR64);
        if rec.len() as i128 != SIZE_END_CENT_DIR64 {
            return Err(OpenError::Bad);
        }
    }
    if !rec.starts_with(b"PK\x06\x06") {
        return Err(OpenError::Bad);
    }
    let sz = u64_at(rec, 4) as i128;
    let dirsize = u64_at(rec, 40) as i128;
    let diroffset = u64_at(rec, 48) as i128;
    if diroffset + dirsize != reloff || sz + 12 != SIZE_END_CENT_DIR64 + extrasz {
        return Err(OpenError::Bad);
    }
    Ok((dirsize, diroffset, offset - extrasz))
}

/// `ZipInfo._decodeExtra`. Errors are BadZipFile.
fn decode_extra(info: &mut Info, mut extra: &[u8], name_crc: u32) -> Result<(), OpenError> {
    while extra.len() >= 4 {
        let tp = u16_at(extra, 0);
        let ln = u16_at(extra, 2) as usize;
        if ln + 4 > extra.len() {
            return Err(OpenError::Bad);
        }
        let mut data = &extra[4..ln + 4];
        if tp == 0x0001 {
            let take = |data: &mut &[u8]| -> Result<i128, OpenError> {
                if data.len() < 8 {
                    return Err(OpenError::Bad);
                }
                let v = u64_at(data, 0) as i128;
                *data = &data[8..];
                Ok(v)
            };
            if info.file_size == 0xFFFF_FFFF_FFFF_FFFF || info.file_size == 0xFFFF_FFFF {
                info.file_size = take(&mut data)?;
            }
            if info.compress_size == 0xFFFF_FFFF {
                info.compress_size = take(&mut data)?;
            }
            if info.header_offset == 0xFFFF_FFFF {
                info.header_offset = take(&mut data)?;
            }
        } else if tp == 0x7075 {
            if data.len() < 5 {
                return Err(OpenError::Bad);
            }
            let (version, crc) = (data[0], u32_at(data, 1));
            if version == 1 && crc == name_crc {
                let name = utf8_strict(&data[5..]).map_err(|_| OpenError::Bad)?;
                if !name.is_empty() {
                    info.filename = sanitize(&name);
                }
            }
        }
        extra = &extra[ln + 4..];
    }
    Ok(())
}

fn crc32(b: &[u8]) -> u32 {
    let mut c = Crc::new();
    c.update(b);
    c.sum()
}

/// `zipfile.ZipFile(BytesIO(data))`: the central directory.
pub fn open(data: &[u8]) -> Result<Archive<'_>, OpenError> {
    let Some((size_cd, offset_cd, location)) = end_rec(data)? else {
        return Err(OpenError::Bad);
    };
    let concat = location - size_cd - offset_cd;
    let start_dir = offset_cd + concat;
    if start_dir < 0 {
        return Err(OpenError::Bad);
    }
    let mut f = Cursor {
        data,
        pos: start_dir,
    };
    let cd = f.read(size_cd);
    let mut c = Cursor { data: cd, pos: 0 };
    let mut infos: Vec<Info> = Vec::new();
    let mut total: i128 = 0;
    while total < size_cd {
        let h = c.read(SIZE_CENTRAL_DIR as i128);
        if h.len() != SIZE_CENTRAL_DIR {
            return Err(OpenError::Bad);
        }
        if &h[..4] != b"PK\x01\x02" {
            return Err(OpenError::Bad);
        }
        let (fn_len, extra_len, comment_len) = (u16_at(h, 28), u16_at(h, 30), u16_at(h, 32));
        let raw_name = c.read(fn_len as i128);
        let name_crc = crc32(raw_name);
        let flags = u16_at(h, 8);
        let orig = decode_name(raw_name, flags).map_err(OpenError::Other)?;
        let extra = c.read(extra_len as i128);
        let _comment = c.read(comment_len as i128);
        let extract_version = h[6];
        if extract_version > MAX_EXTRACT_VERSION {
            return Err(OpenError::Other(format!(
                "zip file version {:.1}",
                extract_version as f64 / 10.0
            )));
        }
        let mut info = Info {
            filename: sanitize(&orig),
            orig_filename: orig,
            flag_bits: flags,
            compress_type: u16_at(h, 10),
            crc: u32_at(h, 16),
            compress_size: u32_at(h, 20) as i128,
            file_size: u32_at(h, 24) as i128,
            header_offset: u32_at(h, 42) as i128,
            end_offset: 0,
        };
        decode_extra(&mut info, extra, name_crc)?;
        info.header_offset += concat;
        infos.push(info);
        total +=
            SIZE_CENTRAL_DIR as i128 + fn_len as i128 + extra_len as i128 + comment_len as i128;
    }
    // `_end_offset`: the next local header (or the central directory).
    let mut order: Vec<usize> = (0..infos.len()).collect();
    order.sort_by_key(|&i| infos[i].header_offset); // stable, like sorted()
    let mut end_offset = start_dir;
    for &i in order.iter().rev() {
        infos[i].end_offset = end_offset;
        end_offset = infos[i].header_offset;
    }
    let mut by_name = HashMap::new();
    for (i, info) in infos.iter().enumerate() {
        by_name.insert(info.filename.clone(), i);
    }
    Ok(Archive {
        data,
        infos,
        by_name,
    })
}

enum Decoder {
    Stored,
    Deflate { d: Decompress, tail: Vec<u8> },
}

/// `ZipExtFile`: the state of one member read.
struct ExtFile<'a> {
    f: Cursor<'a>,
    dec: Decoder,
    compress_left: i128,
    left: i128,
    eof: bool,
    running_crc: Crc,
    expected_crc: u32,
    /// Output limit of one decompress call (None: Python's own limit).
    cap: Option<i128>,
}

impl ExtFile<'_> {
    fn read2(&mut self, n: i128) -> Result<&[u8], ReadError> {
        if self.compress_left <= 0 {
            return Ok(&[]);
        }
        let n = n.max(MIN_READ_SIZE).min(self.compress_left);
        let data = self.f.read(n);
        self.compress_left -= data.len() as i128;
        if data.is_empty() {
            return Err(ReadError::Failed); // EOFError
        }
        Ok(data)
    }

    fn read1(&mut self, n: i128) -> Result<Vec<u8>, ReadError> {
        if self.eof || n <= 0 {
            return Ok(Vec::new());
        }
        let mut data: Vec<u8> = match &mut self.dec {
            Decoder::Deflate { tail, .. } => std::mem::take(tail),
            Decoder::Stored => Vec::new(),
        };
        match self.dec {
            Decoder::Deflate { .. } => {
                if n > data.len() as i128 {
                    let more = self.read2(n - data.len() as i128)?.to_vec();
                    data.extend_from_slice(&more);
                }
            }
            Decoder::Stored => data = self.read2(n)?.to_vec(),
        }
        let compress_left = self.compress_left;
        let cap = self.cap;
        let mut out = match &mut self.dec {
            Decoder::Stored => {
                self.eof = compress_left <= 0;
                data
            }
            Decoder::Deflate { d, tail } => {
                let mut max = n.max(MIN_READ_SIZE);
                if let Some(c) = cap {
                    max = max.min(c);
                }
                let (mut out, rest, stream_end) = inflate(d, &data, max)?;
                *tail = rest;
                self.eof = stream_end || (compress_left <= 0 && tail.is_empty());
                if self.eof {
                    out.extend(flush(d));
                }
                out
            }
        };
        if (out.len() as i128) > self.left {
            out.truncate(self.left.max(0) as usize);
        }
        self.left -= out.len() as i128;
        if self.left <= 0 {
            self.eof = true;
        }
        self.running_crc.update(&out);
        if self.eof && self.running_crc.sum() != self.expected_crc {
            return Err(ReadError::Failed); // Bad CRC-32
        }
        Ok(out)
    }

    /// `ZipExtFile.read(n)`.
    fn read(&mut self, n: i128) -> Result<Vec<u8>, ReadError> {
        let mut buf = Vec::new();
        if n < 0 {
            while !self.eof {
                buf.extend(self.read1(MAX_N)?);
            }
            return Ok(buf);
        }
        let mut n = n;
        while n > 0 && !self.eof {
            let data = self.read1(n)?;
            if n < data.len() as i128 {
                buf.extend_from_slice(&data[..n as usize]);
                break;
            }
            n -= data.len() as i128;
            buf.extend(data);
        }
        Ok(buf)
    }
}

/// `zlib.decompressobj(-15).decompress(data, max_length)`: (output, unconsumed tail,
/// stream end). Like CPython, inflate runs until the output is full, the input is used
/// up, or the stream ends; a data error before that is an exception.
fn inflate(
    d: &mut Decompress,
    input: &[u8],
    max: i128,
) -> Result<(Vec<u8>, Vec<u8>, bool), ReadError> {
    let max = max.max(0) as usize;
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut buf = vec![0u8; max.clamp(1, 1 << 20)];
    loop {
        if out.len() >= max {
            break;
        }
        let room = (max - out.len()).min(buf.len());
        let (in0, out0) = (d.total_in(), d.total_out());
        let st = d
            .decompress(&input[pos..], &mut buf[..room], FlushDecompress::Sync)
            .map_err(|_| ReadError::Failed)?;
        let din = (d.total_in() - in0) as usize;
        let dout = (d.total_out() - out0) as usize;
        pos += din;
        out.extend_from_slice(&buf[..dout]);
        if st == Status::StreamEnd {
            return Ok((out, Vec::new(), true));
        }
        if dout < room {
            break; // input used up, or no progress
        }
    }
    Ok((out, input[pos..].to_vec(), false))
}

/// `decompressobj.flush()` with no input left: the rest of the output. Errors end it
/// quietly, as in CPython.
fn flush(d: &mut Decompress) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let out0 = d.total_out();
        match d.decompress(&[], &mut buf, FlushDecompress::Finish) {
            Ok(st) => {
                let dout = (d.total_out() - out0) as usize;
                out.extend_from_slice(&buf[..dout]);
                if st == Status::StreamEnd || dout < buf.len() {
                    return out;
                }
            }
            Err(_) => return out,
        }
    }
}

impl<'a> Archive<'a> {
    /// `ZipFile.getinfo(name)`: the index of the last entry with this name.
    pub fn index_of(&self, name: &str) -> Option<usize> {
        self.by_name.get(name).copied()
    }

    /// `ZipFile.open(info)`: the checks of the local header, then the reader.
    fn ext_file(&self, i: usize, cap: Option<i128>) -> Result<ExtFile<'a>, ReadError> {
        let info = &self.infos[i];
        if info.header_offset < 0 {
            return Err(ReadError::Failed); // BytesIO: negative seek value
        }
        let mut f = Cursor {
            data: self.data,
            pos: info.header_offset,
        };
        let h = f.read(SIZE_FILE_HEADER as i128);
        if h.len() != SIZE_FILE_HEADER || &h[..4] != b"PK\x03\x04" {
            return Err(ReadError::Failed);
        }
        let (fn_len, extra_len) = (u16_at(h, 26), u16_at(h, 28));
        let fname = f.read(fn_len as i128);
        f.pos += extra_len as i128;
        if info.flag_bits & (MASK_COMPRESSED_PATCH | MASK_STRONG_ENCRYPTION) != 0 {
            return Err(ReadError::Failed);
        }
        let name = decode_name(fname, u16_at(h, 6)).map_err(|_| ReadError::Failed)?;
        if name != info.orig_filename {
            return Err(ReadError::Failed);
        }
        if f.pos + info.compress_size > info.end_offset && info.end_offset != info.header_offset {
            return Err(ReadError::Failed); // Overlapped entries
        }
        if info.flag_bits & MASK_ENCRYPTED != 0 {
            return Err(ReadError::Failed); // password required
        }
        let dec = match info.compress_type {
            STORED => Decoder::Stored,
            DEFLATED => Decoder::Deflate {
                d: Decompress::new(false),
                tail: Vec::new(),
            },
            BZIP2 | LZMA => return Err(ReadError::NotInRust),
            _ => return Err(ReadError::Failed),
        };
        Ok(ExtFile {
            f,
            dec,
            compress_left: info.compress_size,
            left: info.file_size,
            eof: false,
            running_crc: Crc::new(),
            expected_crc: info.crc,
            cap,
        })
    }

    /// `zf.open(info).read(n)`.
    pub fn read(&self, i: usize, n: i128) -> Result<Vec<u8>, ReadError> {
        self.ext_file(i, None)?.read(n)
    }

    /// `zf.read(name)`: the whole member.
    pub fn read_all(&self, i: usize) -> Result<Vec<u8>, ReadError> {
        self.ext_file(i, Some(READ_ALL_CAP))?.read(-1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_errors_like_python() {
        assert_eq!(
            utf8_strict(b"ab\xff").unwrap_err(),
            "'utf-8' codec can't decode byte 0xff in position 2: invalid start byte"
        );
        assert_eq!(
            utf8_strict(b"\xe2\x82(").unwrap_err(),
            "'utf-8' codec can't decode bytes in position 0-1: invalid continuation byte"
        );
        assert_eq!(
            utf8_strict(b"x\xe2\x82").unwrap_err(),
            "'utf-8' codec can't decode bytes in position 1-2: unexpected end of data"
        );
        assert_eq!(
            utf8_strict(b"\xc3(").unwrap_err(),
            "'utf-8' codec can't decode byte 0xc3 in position 0: invalid continuation byte"
        );
    }

    #[test]
    fn cp437_names() {
        assert_eq!(cp437(b"a\x80\xff"), "aÇ\u{a0}");
    }

    #[test]
    fn not_a_zip() {
        assert_eq!(open(b"PK\x03\x04abc").err(), Some(OpenError::Bad));
        assert_eq!(open(b"").err(), Some(OpenError::Bad));
    }
}
