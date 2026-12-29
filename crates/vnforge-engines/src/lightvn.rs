//! Light.vn engine adapter (lightvn.net): `.vndat` archives and
//! `.mcdat` media files.
//!
//! Port of bungaku-moe/LightvnTools `LightvnTools.cs` (GPL-3; the
//! format facts and the published XOR key — sourced from
//! morkt/GARbro issue #440 — are used, all code here is original):
//!
//! * `.vndat` is a **ZIP** file with two generations:
//!   - old: every member is traditional PKWARE ZipCrypto-encrypted with
//!     the fixed password `d6c5fKI3GgBWpZF3Tz6ia3kF0`;
//!   - new: a plain ZIP whose member payloads are additionally
//!     scrambled by the tool's `XOR()`:
//!     `len < 100`: whole payload ^ REVERSED_KEY[i % 25];
//!     `len >= 100`: first 100 bytes ^ KEY[i % 25], last 99 bytes ^
//!     REVERSED_KEY[i % 25]. The tool applies the SAME function in both
//!     directions (so 100..198-byte payloads are only self-inverse
//!     outside the overlap region — a property of the reference,
//!     ported as-is and documented).
//! * `.mcdat` is a bare file scrambled with the same `XOR()`.
//!
//! The Light.vn script format has no public reference (Light.vnTools
//! only ships container/decrypt logic) → text is a documented
//! limitation, not guessed.
//!
//! Repack: empty map ⇒ byte-identical copy. A rebuild re-emits the
//! stored member streams verbatim (they are position-independent) into
//! a freshly-written ZIP — old-layout members keep their ZipCrypto
//! streams, new-layout members keep their XOR-scrambled streams.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, EngineId, OpContext, Result, Support,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const PASSWORD: &[u8; 25] = b"d6c5fKI3GgBWpZF3Tz6ia3kF0";
const REVERSED_KEY: [u8; 25] = [
    0x30, 0x46, 0x6B, 0x33, 0x61, 0x69, 0x36, 0x7A, 0x54, 0x33, 0x46, 0x5A, 0x70, 0x57, 0x42, 0x67,
    0x47, 0x33, 0x49, 0x4B, 0x66, 0x35, 0x63, 0x36, 0x64,
];

/// Light.vnTools `XOR()` — applied in BOTH directions by the reference.
pub fn xor_scramble(data: &mut [u8]) {
    let len = data.len();
    if len < 100 {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= REVERSED_KEY[i % 25];
        }
    } else {
        for i in 0..100 {
            data[i] ^= PASSWORD[i % 25];
        }
        for i in 0..99 {
            let at = len - 99 + i;
            data[at] ^= REVERSED_KEY[i % 25];
        }
    }
}

// ------------------------------------------------------------------ zip

#[derive(Debug, Clone)]
struct ZipMember {
    name: String,
    /// Local-header-relative flags (bit 0: ZipCrypto).
    flags: u16,
    method: u16,
    crc: u32,
    /// Absolute offset of the LOCAL header.
    local_offset: u64,
    stored_size: u64,
    uncompressed_size: u64,
}

#[derive(Debug)]
struct ZipFile_ {
    members: Vec<ZipMember>,
}

fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "u16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn parse_zip(data: &[u8]) -> Result<ZipFile_> {
    // Locate EOCD (scan back like every zip reader).
    if data.len() < 22 {
        return Err(bad(0, "ZIP end-of-central-directory", "short file"));
    }
    let mut eocd = None;
    let scan_start = data.len().saturating_sub(22 + 0xFFFF);
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
        if i == scan_start {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or_else(|| bad(0, "PK\\x05\\x06 EOCD signature", "not a ZIP file"))?;
    let count = le32(data, eocd + 10)? as u16 as usize;
    let cd_size = le32(data, eocd + 12)? as usize;
    let cd_off = le32(data, eocd + 16)? as usize;
    if cd_off + cd_size > data.len() {
        return Err(bad(
            (eocd + 16) as u64,
            "central directory within file",
            "out of bounds",
        ));
    }
    let mut members = Vec::with_capacity(count);
    let mut pos = cd_off;
    for _ in 0..count {
        if le32(data, pos)? != 0x0201_4B50 {
            return Err(bad(
                pos as u64,
                "PK\\x01\\x02 central signature",
                "other bytes",
            ));
        }
        let flags = le16(data, pos + 8)?;
        let method = le16(data, pos + 10)?;
        let crc = le32(data, pos + 16)?;
        let stored_size = le32(data, pos + 20)? as u64;
        let uncompressed_size = le32(data, pos + 24)? as u64;
        let name_len = le16(data, pos + 28)? as usize;
        let extra_len = le16(data, pos + 30)? as usize;
        let local_offset = le32(data, pos + 42)? as u64;
        let name_bytes = data
            .get(pos + 46..pos + 46 + name_len)
            .ok_or_else(|| bad((pos + 46) as u64, "member name", "EOF"))?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        members.push(ZipMember {
            name,
            flags,
            method,
            crc,
            local_offset,
            stored_size,
            uncompressed_size,
        });
        pos += 46 + name_len + extra_len;
    }
    if members.is_empty() {
        return Err(bad(cd_off as u64, "at least one member", "empty ZIP"));
    }
    Ok(ZipFile_ { members })
}

/// Absolute data offset of a member (local header + name + extra).
fn member_data_off(data: &[u8], m: &ZipMember) -> Result<usize> {
    let lo = m.local_offset as usize;
    if le32(data, lo)? != 0x0403_4B50 {
        return Err(bad(
            m.local_offset,
            "PK\\x03\\x04 local signature",
            "other bytes",
        ));
    }
    let name_len = le16(data, lo + 26)? as usize;
    let extra_len = le16(data, lo + 28)? as usize;
    Ok(lo + 30 + name_len + extra_len)
}

// -------------------------------------------------------------- zipcrypto

struct ZipCrypto {
    key0: u32,
    key1: u32,
    key2: u32,
}

impl ZipCrypto {
    fn new(password: &[u8]) -> Self {
        let mut z = ZipCrypto {
            key0: 0x1234_5678,
            key1: 0x2345_6789,
            key2: 0x3456_7890,
        };
        for &b in password {
            z.update(b);
        }
        z
    }

    fn update(&mut self, c: u8) {
        self.key0 = crc32_byte(self.key0, c);
        self.key1 = self
            .key1
            .wrapping_add(self.key0 & 0xFF)
            .wrapping_mul(0x08088405)
            .wrapping_add(1);
        self.key2 = crc32_byte(self.key2, (self.key1 >> 24) as u8);
    }

    fn keystream_byte(&self) -> u8 {
        let temp = (self.key2 | 2) & 0xFFFF;
        (((temp.wrapping_mul(temp ^ 1)) >> 8) & 0xFF) as u8
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            let ks = self.keystream_byte();
            *b ^= ks;
            self.update(*b);
        }
    }
}

fn crc32_byte(crc: u32, byte: u8) -> u32 {
    // table[(crc ^ byte) & 0xff] ^ (crc >> 8) — table computed inline
    // via the reflected polynomial, identical to CPython's generator.
    let idx = ((crc ^ byte as u32) & 0xFF) as usize;
    let mut c = idx as u32;
    for _ in 0..8 {
        c = if c & 1 != 0 {
            0xEDB8_8320 ^ (c >> 1)
        } else {
            c >> 1
        };
    }
    (crc >> 8) ^ c
}

/// Decompress a member stream (stored or raw deflate).
fn inflate_member(method: u16, bytes: &[u8], expected: u64) -> Result<Vec<u8>> {
    match method {
        0 => Ok(bytes.to_vec()),
        8 => {
            use std::io::Read;
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(bytes)
                .read_to_end(&mut out)
                .map_err(|_| bad(0, "valid deflate stream", "corrupt member"))?;
            if out.len() as u64 != expected {
                return Err(bad(
                    0,
                    "member size == declared size",
                    &format!("{} vs {expected}", out.len()),
                ));
            }
            Ok(out)
        }
        m => Err(bad(0, "stored (0) or deflate (8) method", &m.to_string())),
    }
}

/// Full member payload: ZipCrypto layer first, then XOR (new layout),
/// then decompression.
fn member_payload(data: &[u8], m: &ZipMember, old_layout: bool) -> Result<Vec<u8>> {
    let off = member_data_off(data, m)?;
    let end = off + m.stored_size as usize + if m.flags & 1 != 0 { 12 } else { 0 };
    let raw = data
        .get(off..end)
        .ok_or_else(|| bad(off as u64, "member stream", "out of bounds"))?;
    let mut stream: &[u8] = raw;
    let mut decrypted;
    if m.flags & 1 != 0 {
        if raw.len() < 12 {
            return Err(bad(off as u64, "12-byte ZipCrypto header", "short member"));
        }
        decrypted = raw[12..].to_vec();
        let mut header = raw[..12].to_vec();
        let mut zc = ZipCrypto::new(PASSWORD);
        zc.decrypt(&mut header);
        let check = (m.crc >> 24) as u8;
        if header[11] != check {
            return Err(bad(
                (off + 11) as u64,
                &format!("ZipCrypto check byte {check:#04x}"),
                &format!("{:#04x}", header[11]),
            ));
        }
        zc.decrypt(&mut decrypted);
        stream = &decrypted;
    }
    let payload = inflate_member(m.method, stream, m.uncompressed_size)?;
    if old_layout {
        return Ok(payload);
    }
    let mut scrambled = payload;
    xor_scramble(&mut scrambled);
    Ok(scrambled)
}

// ----------------------------------------------------------- zip writer

/// One member for the writer: (name, flags, method, crc, stored stream,
/// uncompressed size).
type ZipMemberOut = (String, u16, u16, u32, Vec<u8>, u64);

fn write_zip(out: &mut Vec<u8>, members: &[ZipMemberOut]) {
    let mut central: Vec<u8> = Vec::new();
    let count = members.len();
    for (name, flags, method, crc, stored, usize_) in members {
        let name_b = name.as_bytes();
        let offset = out.len() as u32;
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0x21u16.to_le_bytes()); // date (1980-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        out.extend_from_slice(&(*usize_ as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(name_b);
        out.extend_from_slice(stored);
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // made by
        central.extend_from_slice(&20u16.to_le_bytes()); // needed
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x21u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        central.extend_from_slice(&(*usize_ as u32).to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(count as u16).to_le_bytes());
    out.extend_from_slice(&(count as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
}

// --------------------------------------------------------------- adapter

fn is_old_layout(z: &ZipFile_) -> bool {
    z.members.iter().any(|m| m.flags & 1 != 0)
}

pub struct LightVnAdapter;

impl EngineAdapter for LightVnAdapter {
    fn id(&self) -> EngineId {
        "lightvn"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial(
                "documented limitation: the script format has no public \
reference",
            ),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if head.as_slice() == b"PK\x03\x04" && ext == "vndat" {
            return Some(Detection::certain(
                "lightvn",
                vec!["ZIP magic + `.vndat` Light.vn naming".into()],
            ));
        }
        if ext == "mcdat" {
            return Some(Detection::heuristic(
                "lightvn",
                0.3,
                vec!["`.mcdat` Light.vn media naming (scramble layout validated on parse)".into()],
            ));
        }
        if head.as_slice() == b"PK\x03\x04" && ext == "dat" {
            return Some(Detection::heuristic(
                "lightvn",
                0.2,
                vec!["ZIP magic + `.dat` extension (Light.vn layout validated on parse)".into()],
            ));
        }
        None
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let ext = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ext == "mcdat" {
            // Bare scrambled media file: write the descrambled copy
            // (Light.vnTools writes `<file>.dec`).
            let mut payload = data.clone();
            xor_scramble(&mut payload);
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("media.mcdat");
            let out_name = format!("{name}.dec");
            write_entry(output_dir, &out_name, &payload)?;
            return Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: 1,
                total_bytes: payload.len() as u64,
                entry_names: vec![out_name],
            });
        }
        let z = parse_zip(&data)?;
        let old = is_old_layout(&z);
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for m in &z.members {
            let payload = member_payload(&data, m, old)?;
            write_entry(output_dir, &m.name, &payload)?;
            files += 1;
            total_bytes += payload.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: z.members.iter().map(|m| m.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // Light.vn scripts have no public format reference (Light.vnTools
        // ships container/decrypt logic only); documented limitation.
        tracing::warn!("lightvn: script format undocumented; no text layer");
        Ok(Vec::new())
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        _ctx: &OpContext,
    ) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let ext = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ext == "mcdat" {
            // No text layer: a non-empty map only exercises the rebuild
            // path; the scramble is involutive for the payload classes we
            // can round-trip, so re-emit verbatim.
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let z = parse_zip(&data)?;
        let old = is_old_layout(&z);
        // Re-emit every stored member stream verbatim (position-
        // independent: the ZipCrypto/XOR/deflate layers are all
        // member-relative).
        let mut members: Vec<(String, u16, u16, u32, Vec<u8>, u64)> = Vec::new();
        for m in &z.members {
            let off = member_data_off(&data, m)?;
            let end = off + m.stored_size as usize + if m.flags & 1 != 0 { 12 } else { 0 };
            let stored = data
                .get(off..end)
                .ok_or_else(|| bad(off as u64, "member stream", "out of bounds"))?
                .to_vec();
            members.push((
                m.name.clone(),
                m.flags,
                m.method,
                m.crc,
                stored,
                m.uncompressed_size,
            ));
        }
        let _ = old;
        let mut out = Vec::with_capacity(data.len());
        write_zip(&mut out, &members);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn unpack_new_layout() {
        let dir = tempfile::tempdir().unwrap();
        let rep = LightVnAdapter
            .unpack(&fixture("lightvn.dat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let script = std::fs::read(dir.path().join("script.txt")).unwrap();
        assert!(script.starts_with(b"// Light.vn free-content script"));
        // tiny.bin: <100 branch of the scramble
        let tiny = std::fs::read(dir.path().join("tiny.bin")).unwrap();
        assert_eq!(tiny.len(), 97);
        assert!(tiny.starts_with(b"tiny-payload-98-bytes"));
        // long.bin: >=199 branch
        let long = std::fs::read(dir.path().join("long.bin")).unwrap();
        assert_eq!(long, bytes_0_255_x4());
    }

    fn bytes_0_255_x4() -> Vec<u8> {
        let mut v = Vec::with_capacity(1024);
        for _ in 0..4 {
            for i in 0..256u32 {
                v.push(i as u8);
            }
        }
        v
    }

    #[test]
    fn unpack_old_layout_zipcrypto() {
        let dir = tempfile::tempdir().unwrap();
        let rep = LightVnAdapter
            .unpack(&fixture("lightvn_old.dat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let script = std::fs::read(dir.path().join("script.txt")).unwrap();
        assert!(script.starts_with(b"// Light.vn free-content script"));
        let blob = std::fs::read(dir.path().join("data.bin")).unwrap();
        assert_eq!(blob, b"OLDFORMAT-BLOB".repeat(8).as_slice());
    }

    #[test]
    fn unpack_mcdat() {
        let dir = tempfile::tempdir().unwrap();
        let rep = LightVnAdapter
            .unpack(&fixture("lightvn.mcdat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 1);
        let dec = std::fs::read(dir.path().join("lightvn.mcdat.dec")).unwrap();
        assert_eq!(dec, b"LIGHTVN-MCDAT-MEDIA-PLACEHOLDER".repeat(8).as_slice());
    }

    #[test]
    fn corrupt_zip_errors_typed() {
        let data = std::fs::read(fixture("lightvn.dat")).unwrap();
        let mut bad_data = data.clone();
        // Clobber the EOCD signature.
        let eocd = bad_data.len() - 22;
        bad_data[eocd] = 0;
        let err = parse_zip(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err:?}");
    }

    #[test]
    fn zipcrypto_check_byte_mismatch_is_typed() {
        let data = std::fs::read(fixture("lightvn_old.dat")).unwrap();
        let z = parse_zip(&data).unwrap();
        let m = &z.members[0];
        let off = member_data_off(&data, m).unwrap();
        let mut bad_data = data.clone();
        bad_data[off + 11] ^= 0xFF; // corrupt the check byte
        let m2 = ZipMember { ..m.clone() };
        let err = member_payload(&bad_data, &m2, true).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err:?}");
    }

    #[test]
    fn extract_text_is_documented_empty() {
        let entries = LightVnAdapter
            .extract_text(&fixture("lightvn.dat"))
            .unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["lightvn.dat", "lightvn_old.dat", "lightvn.mcdat"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.vndat");
            LightVnAdapter
                .repack(&fixture(fix), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(fix)).unwrap(),
                std::fs::read(out).unwrap(),
                "{fix}"
            );
        }
    }

    #[test]
    fn rebuild_keeps_member_streams_loadable() {
        // Non-matching map exercises the rebuild: a freshly written ZIP
        // with the verbatim member streams must unpack identically.
        let mut map = TranslationMap::new();
        map.insert("nothing".into(), "x".into());
        for fix in ["lightvn.dat", "lightvn_old.dat"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("repacked.vndat");
            LightVnAdapter.repack(&fixture(fix), &map, &out).unwrap();
            let a = tempfile::tempdir().unwrap();
            let b = tempfile::tempdir().unwrap();
            LightVnAdapter.unpack(&fixture(fix), a.path()).unwrap();
            LightVnAdapter.unpack(&out, b.path()).unwrap();
            for entry in std::fs::read_dir(a.path()).unwrap() {
                let name = entry.unwrap().file_name();
                let fa = std::fs::read(a.path().join(&name)).unwrap();
                let fb = std::fs::read(b.path().join(&name)).unwrap();
                assert_eq!(fa, fb, "{fix}: {name:?}");
            }
        }
    }

    #[test]
    fn registry_detects_fixtures() {
        let registry = vnforge_core::RegistryBuilder::new()
            .register(Arc::new(LightVnAdapter))
            .build();
        let det = registry.detect(&fixture("lightvn.dat")).unwrap();
        // fixture uses `.dat`; the magic + extension heuristic applies
        assert_eq!(det.engine, "lightvn");
        let det2 = registry.detect(&fixture("lightvn_old.dat")).unwrap();
        assert_eq!(det2.engine, "lightvn");
    }

    #[test]
    fn xor_scramble_matches_tool_semantics() {
        // <100: whole buffer ^ REVERSED_KEY
        let mut small = vec![0u8; 97];
        xor_scramble(&mut small);
        for (i, b) in small.iter().enumerate() {
            assert_eq!(*b, REVERSED_KEY[i % 25]);
        }
        // >=199: first 100 ^ KEY, last 99 ^ REVERSED_KEY
        let mut big = vec![0u8; 300];
        xor_scramble(&mut big);
        for i in 0..100 {
            assert_eq!(big[i], PASSWORD[i % 25]);
        }
        for i in 0..99 {
            assert_eq!(big[300 - 99 + i], REVERSED_KEY[i % 25]);
        }
        assert!(big[150] == 0, "middle untouched");
    }
}
