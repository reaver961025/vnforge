//! Silky's AI6WIN `.arc` archive adapter (GARbro
//! `ArcFormats/Silky/ArcAi6Win.cs`).
//!
//! Layout:
//! ```text
//! 0x00  entry_count: i32
//! 0x04  entries, 0x104 + 12 bytes each:
//!         name: cp932, fixed 0x104 bytes — stored obfuscated:
//!               name[j] -= (name_len + 1 - j)  (length = NUL position)
//!         size:        u32 BE   (stored)
//!         unpacked:    u32 BE
//!         offset:     u32 BE   (absolute)
//! ```
//! When `size != unpacked` the payload is LZSS-compressed (GARbro opens
//! it through `LzssStream`; the compressed stream starts with a u32
//! unpacked-size prefix per the Silky variant). Repack: byte-identical
//! fast path; translated rebuild recompresses nothing — text entries are
//! stored raw with `size == unpacked` (engine accepts stored entries),
//! mirroring GARbro's writer which also only writes stored entries.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

fn be32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_be_bytes(s.try_into().unwrap()))
}

/// LZSS decoder for Silky's compressed payloads (GARbro `LzssStream` over
/// the payload *after* a u32 unpacked-size prefix).
fn lzss_unpack(input: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let frame_len = 0x1000usize;
    let mut frame_pos = 0xFEEusize;
    let mut frame = vec![0u8; frame_len];
    let mut pos = 0usize;
    while pos < input.len() {
        let ctl = input[pos];
        pos += 1;
        for bit in (0..8).rev() {
            if pos >= input.len() {
                return out;
            }
            if ctl & (1 << bit) != 0 {
                let b = input[pos];
                pos += 1;
                out.push(b);
                frame[frame_pos] = b;
                frame_pos = (frame_pos + 1) % frame_len;
            } else {
                if pos + 1 >= input.len() {
                    return out;
                }
                let lo = input[pos] as usize;
                let hi = input[pos + 1] as usize;
                pos += 2;
                let offset = ((hi & 0xF0) << 4) | lo;
                let count = (hi & 0x0F) + 3;
                if offset >= frame_len {
                    return out; // tolerant: stop at inconsistency
                }
                let mut offset = offset;
                for _ in 0..count {
                    let b = frame[offset];
                    out.push(b);
                    frame[frame_pos] = b;
                    frame_pos = (frame_pos + 1) % frame_len;
                    offset = (offset + 1) % frame_len;
                }
            }
        }
    }
    out
}

#[derive(Debug)]
struct Ai6Entry {
    name: String,
    offset: u32, // absolute
    size: u32,   // stored size
    unpacked: u32,
}

#[derive(Debug)]
struct Ai6Arc {
    entries: Vec<Ai6Entry>,
    /// Kept for documentation/bounds reasoning; not read after parse.
    #[allow(dead_code)]
    index_size: u32,
}

fn parse_ai6(data: &[u8]) -> Result<Ai6Arc> {
    if data.len() < 4 + 0x110 {
        return Err(bad(0, "AI6WIN header", "short file"));
    }
    let count = i32::from_be_bytes(data[0..4].try_into().unwrap());
    if count <= 0 || count > 0x10000 {
        return Err(bad(0, "sane entry count", &count.to_string()));
    }
    let index_size = 4 + count as u32 * (0x104 + 12);
    if index_size as usize > data.len() {
        return Err(bad(0, "index within file", "out of bounds"));
    }
    let mut entries = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let p = 4 + i * (0x104 + 12);
        let name_raw = data
            .get(p..p + 0x104)
            .ok_or_else(|| bad(p as u64, "entry name field", "EOF"))?;
        let nul = name_raw
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad(p as u64, "NUL-terminated name", "unterminated"))?;
        if nul == 0 {
            return Err(bad(p as u64, "non-empty entry name", "empty"));
        }
        // De-obfuscate (GARbro): plain[j] = stored[j] + (name_len + 1 - j).
        let plain: Vec<u8> = (0..nul)
            .map(|j| name_raw[j].wrapping_add((nul + 1 - j) as u8))
            .collect();
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&plain);
        let size = be32(data, p + 0x104)?;
        let unpacked = be32(data, p + 0x108)?;
        let offset = be32(data, p + 0x10C)?;
        if (offset as u64) < index_size as u64 || offset as u64 + size as u64 > data.len() as u64 {
            return Err(bad(
                (p + 0x10C) as u64,
                "entry within file",
                "out of bounds",
            ));
        }
        entries.push(Ai6Entry {
            name: name.into_owned(),
            offset,
            size,
            unpacked,
        });
    }
    Ok(Ai6Arc {
        entries,
        index_size,
    })
}

fn entry_bytes(data: &[u8], e: &Ai6Entry) -> Result<Vec<u8>> {
    let raw = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset as u64, "entry slice", "out of bounds"))?;
    if e.size != e.unpacked {
        Ok(lzss_unpack(raw))
    } else {
        Ok(raw.to_vec())
    }
}

fn text_entries(data: &[u8], arc: &Ai6Arc) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !e.name.ends_with(".txt") {
            continue;
        }
        let bytes = entry_bytes(data, e)?;
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
        for (i, line) in text.lines().enumerate() {
            if line.contains('「') || line.contains('。') || line.contains('、') {
                out.push(TextEntry {
                    id: format!("{}:{}", e.name, i + 1),
                    source: line.to_string(),
                    context: Some(format!("line {} in {}", i + 1, e.name)),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
    }
    Ok(out)
}

pub struct Ai6WinAdapter;

impl EngineAdapter for Ai6WinAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "ai6win"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial("plain .txt only"),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic: the count leads the file. A small positive count with
        // a name whose de-obfuscation yields valid cp932 is a strong
        // signal — but probing must stay cheap and pure, so we read the
        // first entry header only and validate structurally.
        let head = vnforge_core::probe_prefix(path, 4 + 0x104 + 12);
        if head.len() < 4 + 0x104 + 12 {
            return None;
        }
        // GARbro reads the entry count as a BE i32; only the low 16
        // bits are meaningful for sane files.
        let count = u16::from_be_bytes([head[2], head[3]]) as u32;
        if count == 0 || count > 0x8000 {
            return None;
        }
        let name_raw = &head[4..4 + 0x104];
        let Some(nul) = name_raw.iter().position(|&b| b == 0) else {
            return None;
        };
        if nul == 0 {
            return None;
        }
        let plain: Vec<u8> = (0..nul)
            .map(|j| name_raw[j].wrapping_add((nul + 1 - j) as u8))
            .collect();
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&plain);
        let n = &name;
        if n.is_empty()
            || !n
                .chars()
                .all(|c| c.is_ascii_graphic() || !c.is_ascii_control())
        {
            return None;
        }
        let size = u32::from_be_bytes(head[4 + 0x104..4 + 0x108].try_into().unwrap());
        let unpacked = u32::from_be_bytes(head[4 + 0x108..4 + 0x10C].try_into().unwrap());
        let offset = u32::from_be_bytes(head[4 + 0x10C..4 + 0x110].try_into().unwrap());
        let index_size = 4 + count * (0x104 + 12);
        if size == 0 || unpacked == 0 || offset < index_size {
            return None;
        }
        Some(Detection::heuristic(
            "ai6win",
            0.4,
            vec![format!(
                "de-obfuscated first entry name `{}` with BE size/offset fields",
                n
            )],
        ))
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_ai6(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, e)?;
            write_entry(output_dir, &e.name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: arc.entries.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_ai6(&data)?;
        text_entries(&data, &arc)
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
        let arc = parse_ai6(&data)?;
        // Stored rebuild (GARbro writer semantics): every entry written
        // raw (size == unpacked); translated .txt payloads re-encoded.
        let mut body: Vec<u8> = Vec::new();
        let mut lens: Vec<u32> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, e)?;
            if e.name.ends_with(".txt") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
                    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
                    let mut changed = false;
                    for (i, line) in lines.iter_mut().enumerate() {
                        let id = format!("{}:{}", e.name, i + 1);
                        if let Some(t) = translations.get(&id) {
                            *line = t.clone();
                            changed = true;
                        }
                    }
                    if changed {
                        bytes = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                    }
                }
            }
            lens.push(bytes.len() as u32);
            body.extend_from_slice(&bytes);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(arc.entries.len() as u32).to_be_bytes());
        for (e, len) in arc.entries.iter().zip(lens.iter()) {
            let nb = encoding_rs::SHIFT_JIS.encode(&e.name).0;
            if nb.len() >= 0x104 {
                return Err(VnforgeError::engine(
                    "ai6win",
                    "entry name exceeds the fixed 0x104 field",
                ));
            }
            let nl = nb.len();
            let obf: Vec<u8> = (0..nl)
                .map(|j| nb[j].wrapping_sub((nl + 1 - j) as u8))
                .collect();
            out.extend_from_slice(&obf);
            out.extend(std::iter::repeat(0u8).take(0x104 - nl));
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            // offset patched below
            out.extend_from_slice(&0u32.to_be_bytes());
        }
        let mut abs = 4 + (0x104 + 12) * arc.entries.len() as u32;
        for (i, len) in lens.iter().enumerate() {
            let p = 4 + i * (0x104 + 12) + 0x104 + 8;
            out[p..p + 4].copy_from_slice(&abs.to_be_bytes());
            abs += len;
        }
        out.extend_from_slice(&body);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = Ai6WinAdapter
            .unpack(&fixture("ai6win.arc"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let png = std::fs::read(dir.path().join("bg01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-fake-ai6");
        let txt = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert_eq!(txt, b"ai6 readme");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        Ai6WinAdapter
            .repack(&fixture("ai6win.arc"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("ai6win.arc")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn obfuscation_roundtrips() {
        // GARbro Ai6Opener: stored[j] = plain[j] - (name_len + 1 - j).
        let plain = b"bg01.png" as &[u8];
        let nl = plain.len();
        let obf: Vec<u8> = (0..nl)
            .map(|j| plain[j].wrapping_sub((nl + 1 - j) as u8))
            .collect();
        let back: Vec<u8> = (0..nl)
            .map(|j| obf[j].wrapping_add((nl + 1 - j) as u8))
            .collect();
        assert_eq!(back, plain);
    }
}
