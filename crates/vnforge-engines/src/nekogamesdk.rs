//! NekoGameSDK (Neko Works; `NEKOPACK4A`) resource-archive adapter.
//!
//! Two public references, and they *disagree* on one point — both are
//! honored:
//! * writer: crskycode/NekoGameSDK_PackTool `NekoPack4A.cs` + `ZipLib.cs`
//!   (SharpZipLib `DeflaterOutputStream` = **raw deflate**, plus a
//!   little-endian u32 of the original length appended after the stream).
//! * reader: GARbro `ArcFormats/NekoSDK/ArcPAK.cs` — its `ZLibStream`
//!   *requires* a zlib header (`0x78`, `%31` check in `ZLibStream.cs`),
//!   otherwise identical framing.
//!
//! Layout (both references agree on everything but the deflate framing):
//! ```text
//! 0x00  "NEKOPACK4A" (10 bytes)
//! 0x0A  index_size: u32
//! 0x0E  index (index_size bytes):
//!         u32 name_len (INCLUDING the trailing NUL; 0 = end of index)
//!         name: name_len bytes, Shift-JIS, '\\' separators
//!         offset: u32 ^ hash    hash = signed-byte sum of the name bytes
//!         length: u32 ^ hash    (as u32, wrapping)
//! 0xE+index_size  data region, per entry in index order:
//!         [zlib (GARbro files) | raw deflate (PackTool files)] stream
//!         u32 original_length trailer
//!         first min(0x20, stored_len) bytes XORed with the keystream
//!         key = (stored_len >> 3) + 0x22; key *= 8 each byte — the
//!         stream collapses to 0 from the 4th byte on, so only the
//!         first 3 payload bytes are ever modified (GARbro decrypts
//!         exactly 4 bytes for the same reason).
//! ```
//! Unpack sniffs the zlib header after decryption (zlib first, raw
//! deflate fallback) so both generations extract. Repack never touches
//! entry payloads — there is no text layer (the `NEKOSDK_ADVSCRIPT2`
//! script body has no public slot-semantics documentation; see
//! `extract_text`) — so stored blobs are re-emitted verbatim with the
//! XORed offset/length fields recomputed, exactly like the PackTool
//! writer layout.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const SIGNATURE: &[u8; 10] = b"NEKOPACK4A";

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

/// PackTool `ComputeHash`: sum of the name bytes as *signed* i8 values,
/// reinterpreted as a wrapping u32.
fn name_hash(name: &[u8]) -> u32 {
    name.iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(b as i8 as i32 as u32))
}

/// In-place PackTool `EncryptData` (self-inverse): first min(0x20, len)
/// bytes against the (len>>3)+0x22 keystream.
fn xor_head(data: &mut [u8]) {
    let mut key = ((data.len() >> 3) + 0x22) as u8;
    for b in data.iter_mut().take(0x20) {
        *b ^= key;
        key = key.wrapping_mul(8);
    }
}

#[derive(Debug, Clone)]
struct NekoEntry {
    /// Archive-internal name, '\\' separators, Shift-JIS on disk.
    name: String,
    name_bytes: Vec<u8>,
    offset: u64,
    stored_len: u64,
}

#[derive(Debug)]
struct NekoArc {
    entries: Vec<NekoEntry>,
    index_size: usize,
}

fn parse_pak(data: &[u8]) -> Result<NekoArc> {
    if data.len() < 0xE {
        return Err(bad(0, "NEKOPACK4A header", "short file"));
    }
    if &data[..10] != SIGNATURE {
        return Err(bad(0, "NEKOPACK4A", "other bytes"));
    }
    let index_size = le32(data, 0xA)? as usize;
    if 0xE + index_size > data.len() {
        return Err(bad(0xA, "index within file", "out of bounds"));
    }
    let mut pos = 0xEusize;
    let end = 0xE + index_size;
    let mut entries = Vec::new();
    while pos + 4 <= end {
        let name_len = le32(data, pos)? as usize;
        pos += 4;
        if name_len == 0 {
            break; // end-of-index marker
        }
        if name_len > 4096 || pos + name_len + 8 > end {
            return Err(bad((pos - 4) as u64, "name within index", "out of bounds"));
        }
        let name_bytes = data[pos..pos + name_len].to_vec();
        pos += name_len;
        // The stored name is NUL-terminated; strip it for the hash-free
        // copy but hash ALL name_len bytes like both references.
        let hash = name_hash(&name_bytes);
        let nul = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_len);
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_bytes[..nul]);
        let offset = le32(data, pos)? ^ hash;
        let stored_len = le32(data, pos + 4)? ^ hash;
        pos += 8;
        let end_off = offset as u64 + stored_len as u64;
        if end_off > data.len() as u64 {
            return Err(bad((pos - 8) as u64, "entry within file", "out of bounds"));
        }
        entries.push(NekoEntry {
            name: name.into_owned(),
            name_bytes,
            offset: offset as u64,
            stored_len: stored_len as u64,
        });
    }
    if entries.is_empty() {
        return Err(bad(4, "at least one entry", "empty index"));
    }
    Ok(NekoArc {
        entries,
        index_size,
    })
}

/// Decrypt the head and decompress the entry payload (zlib sniff with a
/// raw-deflate fallback; the u32 trailer must match the output length).
fn entry_bytes(data: &[u8], e: &NekoEntry) -> Result<Vec<u8>> {
    let start = e.offset as usize;
    let end = start + e.stored_len as usize;
    let blob = data
        .get(start..end)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
    if blob.len() < 5 {
        return Err(bad(e.offset, "deflate stream + u32 trailer", "short entry"));
    }
    let mut head = blob.to_vec();
    xor_head(&mut head);
    let stream = &head[..head.len() - 4];
    let trailer = u32::from_le_bytes(
        head[head.len() - 4..]
            .try_into()
            .map_err(|_| bad(e.offset, "u32 trailer", "short entry"))?,
    );
    let looks_zlib = stream.len() >= 2
        && (stream[0] == 0x78 || stream[0] == 0x58)
        && (((stream[0] as u32) << 8 | stream[1] as u32) % 31 == 0);
    let mut out = inflate_zlib_or_raw(stream, looks_zlib)
        .or_else(|| {
            if looks_zlib {
                inflate_zlib_or_raw(stream, false)
            } else {
                None
            }
        })
        .ok_or_else(|| bad(e.offset, "valid deflate stream", "corrupt data"))?;
    if out.len() as u32 != trailer {
        return Err(bad(
            (end - 4) as u64,
            "trailer == decompressed length",
            &format!("trailer {trailer}, got {}", out.len()),
        ));
    }
    out.shrink_to_fit();
    Ok(out)
}

fn inflate_zlib_or_raw(stream: &[u8], zlib: bool) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    if zlib {
        flate2::read::ZlibDecoder::new(stream)
            .read_to_end(&mut out)
            .ok()?;
    } else {
        flate2::read::DeflateDecoder::new(stream)
            .read_to_end(&mut out)
            .ok()?;
    }
    Some(out)
}

/// Archive-internal ('\\') name → extraction path ('/').
fn output_name(e: &NekoEntry) -> String {
    e.name.replace('\\', "/")
}

pub struct NekoGameSdkAdapter;

impl EngineAdapter for NekoGameSdkAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "nekogamesdk"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial(
                "documented limitation: NEKOSDK_ADVSCRIPT2 string-slot \
semantics are unpublished",
            ),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 10);
        if head.as_slice() == SIGNATURE {
            return Some(Detection::certain(
                "nekogamesdk",
                vec!["magic `NEKOPACK4A` at offset 0".into()],
            ));
        }
        if path.extension().and_then(|e| e.to_str()) == Some("pak") {
            return Some(Detection::heuristic(
                "nekogamesdk",
                0.2,
                vec!["`.pak` extension (NEKOPACK layout validated on parse)".into()],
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
        let arc = parse_pak(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, e)?;
            write_entry(output_dir, &output_name(e), &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: arc.entries.iter().map(output_name).collect(),
        })
    }

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // Scripts are NEKOSDK_ADVSCRIPT2 node graphs; the only public
        // description (mnakamura1337/engine_nekosdk kaitai spec) fixes a
        // node size but documents 33 string slots per node with no
        // dialogue-vs-label semantics, and the decompiler submodules are
        // empty. Not guessed (project rule); documented limitation.
        tracing::warn!(
            "nekogamesdk: NEKOSDK_ADVSCRIPT2 string-slot semantics undocumented; no text layer"
        );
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
        let arc = parse_pak(&data)?;
        // No text ids exist, so no payload ever changes: keep every
        // stored blob verbatim and rebuild in the PackTool writer layout
        // (signature, index with patched offset/length fields, data).
        let blobs: Vec<&[u8]> = arc
            .entries
            .iter()
            .map(|e| {
                data.get(e.offset as usize..(e.offset + e.stored_len) as usize)
                    .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut index = Vec::with_capacity(arc.index_size);
        let mut field_pos = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            index.extend_from_slice(&((e.name_bytes.len() as u32).to_le_bytes()));
            index.extend_from_slice(&e.name_bytes);
            field_pos.push(index.len());
            index.extend_from_slice(&[0u8; 8]); // offset/length, patched below
        }
        index.extend_from_slice(&0u32.to_le_bytes()); // end-of-index marker
        let mut out = Vec::with_capacity(0xE + index.len() + data.len());
        out.extend_from_slice(SIGNATURE);
        out.extend_from_slice(&(index.len() as u32).to_le_bytes());
        let data_base = 0xE + index.len();
        out.extend_from_slice(&index);
        let mut running = data_base as u64;
        for ((e, blob), fp) in arc.entries.iter().zip(blobs.iter()).zip(field_pos.iter()) {
            let hash = name_hash(&e.name_bytes);
            let fp = 0xE + fp; // field_pos is relative to the index region
            out[fp..fp + 4].copy_from_slice(&((running as u32) ^ hash).to_le_bytes());
            out[fp + 4..fp + 8].copy_from_slice(&((blob.len() as u32) ^ hash).to_le_bytes());
            out.extend_from_slice(blob);
            running += blob.len() as u64;
        }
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
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = NekoGameSdkAdapter
            .unpack(&fixture("nekogamesdk.pak"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let script = std::fs::read(dir.path().join("data/script.txt")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&script);
        assert!(t.contains("桜の下で約束をしよう。"));
        let png = std::fs::read(dir.path().join("bg/title.png")).unwrap();
        assert_eq!(png, bytes_iter());
        assert_eq!(rep.total_bytes, (script.len() + png.len()) as u64);
    }

    fn bytes_iter() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..768u32 {
            v.push((i % 256) as u8);
        }
        v.extend_from_slice(b"PNGDATA-tail");
        v
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("nekogamesdk.pak")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_pak(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { offset: 0, .. }));
    }

    #[test]
    fn corrupt_trailer_errors_typed() {
        let data = std::fs::read(fixture("nekogamesdk.pak")).unwrap();
        let arc = parse_pak(&data).unwrap();
        let mut bad_data = data.clone();
        let e = &arc.entries[0];
        bad_data[(e.offset + e.stored_len - 1) as usize] ^= 0xFF;
        let err = entry_bytes(&bad_data, e).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn registry_detects_fixture() {
        let registry = vnforge_core::RegistryBuilder::new()
            .register(Arc::new(NekoGameSdkAdapter))
            .build();
        let det = registry.detect(&fixture("nekogamesdk.pak")).unwrap();
        assert_eq!(det.engine, "nekogamesdk");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn extract_text_is_documented_empty() {
        let entries = NekoGameSdkAdapter
            .extract_text(&fixture("nekogamesdk.pak"))
            .unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pak");
        NekoGameSdkAdapter
            .repack(&fixture("nekogamesdk.pak"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("nekogamesdk.pak")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn rebuild_with_unrelated_map_repacks_identically() {
        // No text layer: even a non-empty map only exercises the rebuild
        // path, which re-emits the stored blobs verbatim.
        let mut map = TranslationMap::new();
        map.insert("nothing.txt:1".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pak");
        NekoGameSdkAdapter
            .repack(&fixture("nekogamesdk.pak"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        assert_eq!(rebuilt, std::fs::read(fixture("nekogamesdk.pak")).unwrap());
        // And the rebuilt archive re-parses to the same entries.
        let arc2 = parse_pak(&rebuilt).unwrap();
        assert_eq!(arc2.entries.len(), 2);
        assert_eq!(arc2.entries[0].name, "data\\script.txt");
    }
}
