//! Liar-soft `.xfl` archive adapter (GARbro `ArcFormats/Liar/ArcXFL.cs`).
//!
//! Layout (byte offsets relative to *container start*):
//! ```text
//! 0x00  signature u32 = 0x0001424C ('LB\x01\x00' LE)
//! 0x04  dir_size: u32  (= count * 40)
//! 0x08  count: i32
//! 0x0C  entries, 40 bytes each:
//!         name: cp932, fixed 32 bytes, NUL-padded
//!         offset: u32 (relative to data region = 0x0C + dir_size)
//!         size: u32
//! ```
//!
//! `.xfl` entries whose payload starts with the same signature are nested
//! containers; GARbro recurses and merges them under the nested name
//! (`name/child`). GARbro declares the format `CanWrite=true` and its
//! `Create` writes a *flat* archive with 32-byte names + trailing
//! offset/size fields — this adapter's rebuild path mirrors exactly that
//! layout (12-byte header + 40-byte entries + data), with sub-archive
//! structure preserved by writing nested entries as standalone child XFL
//! containers.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const SIG: u32 = 0x0001_424C;

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug, Clone)]
struct XflEntry {
    /// Full path (nested containers joined with `/`).
    name: String,
    /// Absolute offsets in the root file.
    offset: u32,
    size: u32,
}

fn read_container(
    data: &[u8],
    base: u64,
    max: u64,
    root: &str,
    out: &mut Vec<XflEntry>,
) -> Result<()> {
    let sig = le32(data, base as usize)?;
    if sig != SIG {
        return Err(bad(base, "XFL signature 0x0001424C", "other bytes"));
    }
    let dir_size = le32(data, base as usize + 4)? as u64;
    let count = le32(data, base as usize + 8)? as i64;
    if count < 0 || count > 0x10000 {
        return Err(bad(base + 8, "sane entry count", &count.to_string()));
    }
    let data_offset = base + dir_size + 12;
    if dir_size >= max || data_offset >= max {
        return Err(bad(base + 4, "directory within container", "out of bounds"));
    }
    for i in 0..count as usize {
        let p = (base + 12 + i as u64 * 40) as usize;
        let name_raw = data
            .get(p..p + 32)
            .ok_or_else(|| bad(p as u64, "entry name field", "EOF"))?;
        let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(32);
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_raw[..nul]);
        let entry_offset = data_offset + le32(data, p + 32)? as u64;
        let entry_size = le32(data, p + 36)? as u64;
        let full = if root.is_empty() {
            name.clone().into_owned()
        } else {
            format!("{}/{}", root, name)
        };
        if name.ends_with(".xfl")
            && entry_size >= 12
            && data
                .get(entry_offset as usize..entry_offset as usize + 4)
                .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                == Some(SIG)
        {
            // Nested container: recurse, merging children under `full`.
            read_container(data, entry_offset, entry_offset + entry_size, &full, out)?;
            continue;
        }
        let end = entry_offset + entry_size;
        if end > max || end > data.len() as u64 {
            return Err(bad(
                (p + 32) as u64,
                "entry within container",
                "out of bounds",
            ));
        }
        out.push(XflEntry {
            name: full,
            offset: entry_offset as u32,
            size: entry_size as u32,
        });
    }
    Ok(())
}

fn parse_xfl(data: &[u8]) -> Result<Vec<XflEntry>> {
    if data.len() < 12 {
        return Err(bad(0, "XFL header", "short file"));
    }
    let mut entries = Vec::new();
    read_container(data, 0, data.len() as u64, "", &mut entries)?;
    if entries.is_empty() {
        return Err(bad(0, "at least one entry", "empty archive"));
    }
    Ok(entries)
}

fn entry_bytes(data: &[u8], e: &XflEntry) -> Result<Vec<u8>> {
    data.get(e.offset as usize..(e.offset + e.size) as usize)
        .map(|s| s.to_vec())
        .ok_or_else(|| bad(e.offset as u64, "entry slice", "out of bounds"))
}

fn text_entries(data: &[u8], entries: &[XflEntry]) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in entries {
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

/// Build a flat XFL container for `(name, bytes)` (GARbro `Create`
/// layout: 12-byte header, 40-byte entries with offset/size patched in a
/// second pass, then raw data).
fn build_container<S: AsRef<str>>(items: &[(S, Vec<u8>)]) -> Vec<u8> {
    let dir_size = 40 * items.len() as u32;
    let mut out = Vec::with_capacity(
        12 + dir_size as usize + items.iter().map(|(_, b)| b.len()).sum::<usize>(),
    );
    out.extend_from_slice(&SIG.to_le_bytes());
    out.extend_from_slice(&dir_size.to_le_bytes());
    out.extend_from_slice(&(items.len() as i32).to_le_bytes());
    let data_base = 12 + dir_size as usize;
    let mut rel = 0u32;
    for (name, bytes) in items {
        let nb = encoding_rs::SHIFT_JIS.encode(name.as_ref()).0;
        out.extend_from_slice(&nb);
        out.extend(std::iter::repeat(0u8).take(32 - nb.len().min(32)));
        out.extend_from_slice(&rel.to_le_bytes());
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        rel += bytes.len() as u32;
    }
    for (_, bytes) in items {
        out.extend_from_slice(bytes);
    }
    debug_assert_eq!(out.len(), data_base + rel as usize);
    out
}

pub struct LiarAdapter;

impl EngineAdapter for LiarAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "liar"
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
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == &SIG.to_le_bytes() {
            return Some(Detection::certain(
                "liar",
                vec!["XFL signature 0x0001424C at offset 0".to_string()],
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
        let entries = parse_xfl(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &entries {
            let bytes = entry_bytes(&data, e)?;
            write_entry(output_dir, &e.name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: entries.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let entries = parse_xfl(&data)?;
        text_entries(&data, &entries)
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
        let entries = parse_xfl(&data)?;
        // Apply translations to .txt payloads.
        let mut items: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());
        for e in &entries {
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
            items.push((e.name.clone(), bytes));
        }
        // Rebuild as nested containers preserving directory structure:
        // group entries by their first path segment; a group with a `/`
        // becomes a child `.xfl` container inside the parent.
        let out = build_nested(&items)?;
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

/// Recursively build the container tree: entries sharing a directory
/// prefix go into one child XFL named `<dir>.xfl` (the engine's own
/// nesting convention, mirrored from GARbro's recursion on read).
fn build_nested(items: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    #[derive(Default)]
    struct Node {
        files: Vec<(String, Vec<u8>)>, // file name -> bytes
        dirs: Vec<(String, Node)>,     // dir name -> subtree
    }
    let mut root = Node::default();
    for (name, bytes) in items {
        let mut node = &mut root;
        let parts: Vec<&str> = name.split('/').collect();
        for seg in &parts[..parts.len() - 1] {
            let seg = seg.to_string();
            if !node.dirs.iter().any(|(n, _)| *n == seg) {
                node.dirs.push((seg.clone(), Node::default()));
            }
            let idx = node.dirs.iter().position(|(n, _)| *n == seg).unwrap();
            node = &mut node.dirs[idx].1;
        }
        let file = parts[parts.len() - 1].to_string();
        node.files.push((file, bytes.clone()));
    }
    fn flatten(node: &Node) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = node
            .files
            .iter()
            .map(|(n, b)| (n.clone(), b.clone()))
            .collect();
        for (dir, child) in &node.dirs {
            let inner = flatten(child);
            let blob = build_container(&inner);
            // Directory segments from parsed nested containers already
            // carry the ".xfl" suffix (VFS.CombinePath semantics); only
            // synthesize the suffix for plain directories.
            let name = if dir.ends_with(".xfl") {
                dir.clone()
            } else {
                format!("{}.xfl", dir)
            };
            out.push((name, blob));
        }
        out
    }
    let root_items = flatten(&root);
    Ok(build_container(&root_items))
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
        let rep = LiarAdapter
            .unpack(&fixture("liar.xfl"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let txt = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert_eq!(txt, b"xfl readme");
        let dat = std::fs::read(dir.path().join("bg01.dat")).unwrap();
        assert_eq!(dat, b"\x89XFL-data");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.xfl");
        LiarAdapter
            .repack(&fixture("liar.xfl"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("liar.xfl")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("liar.xfl")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_xfl(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn translated_nested_rebuild_roundtrips() {
        // Unpack → translate → repack → unpack again yields translated text.
        let dir = tempfile::tempdir().unwrap();
        LiarAdapter
            .unpack(&fixture("liar_nested.xfl"), dir.path())
            .unwrap();
        let mut translations = TranslationMap::new();
        translations.insert("ev01.xfl/ev01.txt:1".to_string(), "hola".to_string());
        let out = dir.path().join("out.xfl");
        LiarAdapter
            .repack(&fixture("liar_nested.xfl"), &translations, &out)
            .unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        LiarAdapter.unpack(&out, dir2.path()).unwrap();
        // Nested container names keep the ".xfl" suffix as the directory
        // (GARbro VFS.CombinePath semantics): ev01.xfl/ev01.txt.
        let txt = std::fs::read(dir2.path().join("ev01.xfl").join("ev01.txt")).unwrap();
        assert_eq!(txt, b"hola");
    }
}
