//! OLE (Compound File) files: a fast proof that Python's macro check finds nothing.
//! Files that can have macros go to `olevba.rs`.
//!
//! Python runs `archives.ole_macro_hits`, which uses oletools 0.60.2 (`VBA_Parser`,
//! olefile 0.47). That check gives hits only when `detect_vba_macros()` is true, and
//! every error gives no hits. `detect_vba_macros()` is true only when:
//!
//! 1. a storage named "VBA" (any case) exists, with the PROJECT, VBA/_VBA_PROJECT and
//!    VBA/dir streams, or
//! 2. the data of any stream (also orphan directory entries) contains `Attribut\0`, or
//! 3. the file is a PowerPoint 97-2003 file (PptParser reads zlib-compressed VBA
//!    storages from the "PowerPoint Document" stream), or
//! 4. olefile cannot open the file and another `VBA_Parser` format matches (ZIP,
//!    Word 2003 XML, Flat OPC, MHT).
//!
//! [`may_have_macros`] returns true when any of these is possible. It does not parse the
//! file. It looks for byte patterns that each case needs:
//!
//! * Directory entry names are UTF-16LE in 128-byte entries, and an entry is never
//!   split across sectors. So a "VBA" storage or a "PowerPoint Document" stream puts
//!   that name, in one piece, in the file.
//! * olefile reads stream data in sectors of 512 or 4096 bytes and mini sectors of 64
//!   bytes, and each one starts at a file offset that is a multiple of 64 (sector `n`
//!   is at `(n + 1) * sector_size`). `Attribut\0` is 9 bytes, so in the file it is in
//!   one piece, or in two pieces where the first piece ends and the second piece
//!   starts at a multiple of 64. The check looks for both forms.
//!
//! Files with other sector sizes go to Python. When `may_have_macros` is false, the
//! Python result is "no hits", and Rust gives that result without Python.
//!
//! Python without oletools uses a byte check (`V\0B\0A\0`, `_VBA_PROJECT`, `VBA\0` in
//! the first MB). Those files also go to Python, so both set-ups give the same result.

/// `Attribut\0`, the start of compressed VBA source code ("Attribute VB_Name").
const ATTRIBUT: &[u8] = b"Attribut\x00";

/// True if Python could find VBA macros in this OLE file (run `olevba.rs`).
pub fn may_have_macros(data: &[u8]) -> bool {
    if data.len() < 512 {
        return true;
    }
    // olefile reads the shifts from the header (offsets 0x1E and 0x20).
    let sector_shift = u16::from_le_bytes([data[0x1E], data[0x1F]]);
    let mini_shift = u16::from_le_bytes([data[0x20], data[0x21]]);
    if !matches!(sector_shift, 9 | 12) || mini_shift != 6 {
        return true;
    }
    let first_mb = &data[..data.len().min(1 << 20)];
    if find(first_mb, b"_VBA_PROJECT") || find(first_mb, b"VBA\x00") {
        return true;
    }
    if find_utf16_nocase(data, "vba")
        || find_utf16_nocase(data, "powerpoint document")
        || find_utf16_nocase(data, "current user")
    {
        return true;
    }
    if find(data, b"PK\x05\x06")
        || find(
            data,
            b"http://schemas.microsoft.com/office/word/2003/wordml",
        )
        || find(data, b"http://schemas.microsoft.com/office/2006/xmlPackage")
    {
        return true;
    }
    let lower = data.to_ascii_lowercase();
    if find(&lower, b"mime") && find(&lower, b"version") && find(&lower, b"multipart") {
        return true;
    }
    attribut_possible(data)
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

/// `name` (ASCII) as UTF-16LE, any case, anywhere in `data`.
fn find_utf16_nocase(data: &[u8], name: &str) -> bool {
    let pat: Vec<u8> = name.bytes().flat_map(|b| [b, 0]).collect();
    if data.len() < pat.len() {
        return false;
    }
    data.windows(pat.len()).any(|w| {
        w.iter()
            .zip(&pat)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

/// `Attribut\0` in one piece, or split at a 64-byte boundary into a prefix that ends at
/// one boundary and the rest that starts at a boundary (the same or another one).
fn attribut_possible(data: &[u8]) -> bool {
    if find(data, ATTRIBUT) {
        return true;
    }
    let n = ATTRIBUT.len();
    let mut prefix = [false; 9]; // prefix[k]: ATTRIBUT[..k] ends at a boundary
    let mut suffix = [false; 9]; // suffix[k]: ATTRIBUT[k..] starts at a boundary
    let mut off = 64;
    while off <= data.len() {
        for k in 1..n {
            if !prefix[k] && off >= k && data[off - k..off] == ATTRIBUT[..k] {
                prefix[k] = true;
            }
            if !suffix[k] && off + (n - k) <= data.len() && data[off..off + n - k] == ATTRIBUT[k..]
            {
                suffix[k] = true;
            }
        }
        off += 64;
    }
    (1..n).any(|k| prefix[k] && suffix[k])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Vec<u8> {
        let mut d = vec![0u8; 2048];
        d[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        d[0x1E] = 9;
        d[0x20] = 6;
        d
    }

    #[test]
    fn plain_file_has_no_macros() {
        assert!(!may_have_macros(&header()));
    }

    #[test]
    fn markers_send_to_python() {
        let mut d = header();
        d[1000..1006].copy_from_slice(b"v\0B\0a\0");
        assert!(may_have_macros(&d));
        let mut d = header();
        d[0x1E] = 10;
        assert!(may_have_macros(&d));
        let mut d = header();
        d[700..709].copy_from_slice(ATTRIBUT);
        assert!(may_have_macros(&d));
    }

    #[test]
    fn split_attribut_is_found() {
        let mut d = header();
        d[1024 - 3..1024].copy_from_slice(&ATTRIBUT[..3]);
        assert!(!may_have_macros(&d));
        d[1536..1536 + 6].copy_from_slice(&ATTRIBUT[3..]);
        assert!(may_have_macros(&d));
    }
}
