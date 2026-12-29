//! EAGLS engine adapter — IDX/PAK archives and DAT scenario scripts.
//!
//! Port of vagmr/Eagls_engine_tool (MIT, C++17): the `1qaz2wsx…` index
//! cipher over an MSVC `rand()` LCG (`state = state*214013 + 2531011`,
//! output `(state >> 16) & 0x7FFF`), the two known slot layouts, and the
//! DAT script body cipher (`EAGLS_SYSTEM` key, every other byte from
//! 3600, seed = last byte of the file, sign-extended).
//!
//! IDX layout (the file size must EXACTLY match one known layout — the
//! reference rejects anything else rather than guessing):
//! ```text
//! 28-byte records: name[20] + offset u32 + size u32   ×10000 slots
//!                 + trailing u32 seed              = 280004 bytes
//! 40-byte records: name[24] + offset u64 + size u32 + 4 reserved
//!                 ×10000 slots + trailing u32 seed = 400004 bytes
//! ```
//! The slot-table bytes are XORed with
//! `key[msvc_rand(seed).next() % 46]` per byte (key:
//! `1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/-@:^[]`); the trailing
//! 4-byte seed is plaintext. `record[0] == 0` marks an empty slot; for
//! the 40-byte layout a length of 0 terminates the engine's scan (the
//! slots after it are inaccessible). Slot offsets carry the constant
//! base 5963: physical pak offset = stored offset − 5963. The `.pak`
//! data file is the same-stem sibling of the `.idx`.
//!
//! DAT scripts (the `.dat` entries inside the pak): a 3600-byte header of
//! 100 × 36-byte label records (name[32] + u32 body offset), a body whose
//! every OTHER byte (from 3600, step 2) is XORed with
//! `EAGLS_SYSTEM[msvc_rand(seed).next() % 12]` (seed = the final byte,
//! sign-extended), a body-terminating NUL and the seed byte. Text =
//! `"`-quoted literals containing bytes ≥ 0x80 (with an optional
//! `&digits` id prefix) and `#name` speaker markers (≤12 bytes, ended by
//! `\r` or `=`), cp932.
//!
//! Repack: empty translation map ⇒ byte-identical copy of the IDX
//! (the pak is untouched). Translated rebuild: DAT text splices are
//! same-size (typed error otherwise), the patched DAT re-encrypts with
//! its own seed; untouched entries keep their stored pak bytes verbatim
//! and only the affected slot's offset/size fields are rewritten in the
//! decrypted template, then the table re-encrypts with the ORIGINAL seed
//! (the reference's lossless discipline).

use std::path::{Path, PathBuf};

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const INDEX_KEY: &[u8; 46] = b"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/-@:^[]";
const DAT_KEY: &[u8; 12] = b"EAGLS_SYSTEM";
const DAT_HEADER_SIZE: usize = 3600;
const PAK_OFFSET_BASE: u64 = 5963;
const SLOT_COUNT: usize = 10_000;

/// MSVC CRT `rand()` — `state = state*214013 + 2531011`, output
/// `(state >> 16) & 0x7FFF` (the reference `MsvcRand`).
struct MsvcRand {
    state: u32,
}

impl MsvcRand {
    fn new(seed: u32) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u32 {
        self.state = self.state.wrapping_mul(214013).wrapping_add(2531011);
        (self.state >> 16) & 0x7FFF
    }
}

/// Symmetric index cipher: each byte XORs with
/// `INDEX_KEY[rand() % 46]`, one draw per byte.
fn apply_index_cipher(data: &mut [u8], seed: u32) {
    let mut rnd = MsvcRand::new(seed);
    for b in data.iter_mut() {
        let k = INDEX_KEY[(rnd.next() % INDEX_KEY.len() as u32) as usize];
        *b ^= k;
    }
}

/// Symmetric DAT body cipher: every OTHER byte from 3600 (step 2),
/// `DAT_KEY[rand() % 12]`, one draw per XORed byte; the seed is the last
/// byte of the file, sign-extended before seeding.
fn apply_dat_body(data: &mut [u8], seed: u8) {
    let signed = seed as i8 as i32 as u32;
    let mut rnd = MsvcRand::new(signed);
    let mut i = DAT_HEADER_SIZE;
    while i + 1 < data.len() {
        let k = DAT_KEY[(rnd.next() % DAT_KEY.len() as u32) as usize];
        data[i] ^= k;
        i += 2;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// 28-byte records: name[20] + u32 offset + u32 size.
    Rec28,
    /// 40-byte records: name[24] + u64 offset + u32 size + 4 reserved.
    Rec40,
}

impl Layout {
    fn record_size(self) -> usize {
        match self {
            Layout::Rec28 => 28,
            Layout::Rec40 => 40,
        }
    }

    fn index_file_size(self) -> usize {
        SLOT_COUNT * self.record_size() + 4
    }

    fn detect(index_len: usize) -> Option<Layout> {
        match index_len {
            n if n == Layout::Rec28.index_file_size() => Some(Layout::Rec28),
            n if n == Layout::Rec40.index_file_size() => Some(Layout::Rec40),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct EaglsEntry {
    name: String,
    /// Physical offset in the .pak (stored offset − 5963).
    pak_offset: u64,
    size: u32,
    /// Slot index (for the table rewrite).
    slot: usize,
}

#[derive(Debug)]
struct EaglsArchive {
    layout: Layout,
    seed: u32,
    /// Decrypted slot table (the repack template).
    table: Vec<u8>,
    entries: Vec<EaglsEntry>,
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| bad(off as u64, "u64", "EOF"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

fn parse_idx(data: &[u8], pak_len: u64) -> Result<EaglsArchive> {
    let layout = Layout::detect(data.len()).ok_or_else(|| {
        VnforgeError::parse(
            0,
            "IDX size matches a known layout (28×10000+4 or 40×10000+4)",
            &data.len().to_string(),
        )
    })?;
    let table_size = SLOT_COUNT * layout.record_size();
    let seed = le32(data, table_size)?;
    let mut table = data[..table_size].to_vec();
    apply_index_cipher(&mut table, seed);
    let rec = layout.record_size();
    let mut entries = Vec::new();
    for slot in 0..SLOT_COUNT {
        let record = &table[slot * rec..(slot + 1) * rec];
        let size = le32(
            record,
            match layout {
                Layout::Rec28 => 24,
                Layout::Rec40 => 32,
            },
        )?;
        if layout == Layout::Rec40 && size == 0 {
            // zero-length terminator: the engine stops here
            break;
        }
        if record[0] == 0 {
            continue; // empty slot
        }
        let (name_field, offset) = match layout {
            Layout::Rec28 => (&record[..20], le32(record, 20)? as u64),
            Layout::Rec40 => (&record[..24], le64(record, 24)?),
        };
        let name_end = name_field.iter().position(|&b| b == 0).ok_or_else(|| {
            bad(
                slot as u64 * rec as u64,
                "NUL-terminated name",
                "unterminated",
            )
        })?;
        let name = String::from_utf8_lossy(&name_field[..name_end]).into_owned();
        if offset < PAK_OFFSET_BASE {
            return Err(bad(
                slot as u64 * rec as u64,
                "offset ≥ 5963 (the pak offset base)",
                &offset.to_string(),
            ));
        }
        let pak_offset = offset - PAK_OFFSET_BASE;
        if pak_offset + u64::from(size) > pak_len {
            return Err(bad(
                slot as u64 * rec as u64,
                "entry within the pak file",
                "out of bounds",
            ));
        }
        entries.push(EaglsEntry {
            name,
            pak_offset,
            size,
            slot,
        });
    }
    Ok(EaglsArchive {
        layout,
        seed,
        table,
        entries,
    })
}

/// The `.pak` sibling of an `.idx` path (same stem).
fn pak_sibling(idx: &Path) -> PathBuf {
    idx.with_extension("pak")
}

// ---------------------------------------------------------------------------
// DAT scripts
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct DatScript {
    decrypted: Vec<u8>,
}

fn decode_dat(data: &[u8]) -> Result<DatScript> {
    if data.len() < DAT_HEADER_SIZE + 2 {
        return Err(bad(
            0,
            "DAT with a 3600-byte header, terminator and seed",
            "short file",
        ));
    }
    let seed = data[data.len() - 1];
    let mut decrypted = data.to_vec();
    apply_dat_body(&mut decrypted, seed);
    // The body terminator: a NUL right before the seed byte.
    if decrypted[decrypted.len() - 2] != 0 {
        return Err(bad(
            decrypted.len() as u64 - 2,
            "body-terminating NUL",
            "other bytes (not a DAT script?)",
        ));
    }
    Ok(DatScript { decrypted })
}

/// The text spans of a DAT script (reference `scan_script`): `"`-quoted
/// literals with a non-ASCII byte (optional `&digits` id prefix) and
/// `#name` speakers.
#[derive(Debug)]
struct ScannedText {
    /// (begin, end, id) — quoted literal content spans (absolute offsets).
    quoted: Vec<(usize, usize, u32)>,
    /// (begin, end) — speaker name spans.
    speakers: Vec<(usize, usize)>,
}

const NO_TEXT_ID: u32 = u32::MAX;

fn scan_dat(script: &DatScript) -> Result<ScannedText> {
    let data = &script.decrypted;
    let body_begin = DAT_HEADER_SIZE;
    let body_end = data.len() - 2; // the terminating NUL position
    let mut scanned = ScannedText {
        quoted: Vec::new(),
        speakers: Vec::new(),
    };
    let mut i = body_begin;
    while i < body_end {
        let c = data[i];
        if c == b'"' {
            let mut j = i + 1;
            while j < body_end && data[j] != b'"' {
                j += 1;
            }
            if j >= body_end {
                return Err(bad(i as u64, "closing quote", "unpaired quote"));
            }
            let has_non_ascii = data[i + 1..j].iter().any(|&b| b >= 0x80);
            if has_non_ascii {
                // optional `&digits` id prefix before the opening quote
                let mut id = NO_TEXT_ID;
                let mut q = i;
                let mut digits = 0usize;
                while q > body_begin && digits < 6 && data[q - 1].is_ascii_digit() {
                    q -= 1;
                    digits += 1;
                }
                if digits > 0 && q > body_begin && data[q - 1] == b'&' {
                    let mut value = 0u32;
                    for &d in &data[q..i] {
                        value = value.wrapping_mul(10).wrapping_add(u32::from(d - b'0'));
                    }
                    id = value;
                }
                scanned.quoted.push((i + 1, j, id));
            }
            i = j + 1;
        } else if c == b'#' {
            let mut j = i + 1;
            let mut length = 0usize;
            while j < body_end
                && length < 12
                && data[j] != b'\r'
                && data[j] != b'\n'
                && data[j] != b'#'
                && data[j] != b'&'
                && data[j] != b'='
            {
                j += 1;
                length += 1;
            }
            if length == 0 || j >= body_end || (data[j] != b'\r' && data[j] != b'=') {
                return Err(bad(i as u64, "speaker marker", "malformed # marker"));
            }
            scanned.speakers.push((i + 1, j));
            i = j;
        } else {
            i += 1;
        }
    }
    Ok(scanned)
}

fn dat_text(name: &str, script: &DatScript, out: &mut Vec<TextEntry>) -> Result<()> {
    let scanned = scan_dat(script)?;
    let data = &script.decrypted;
    for (k, (begin, end, id)) in scanned.quoted.iter().enumerate() {
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&data[*begin..*end]);
        out.push(TextEntry {
            id: format!("{}:q{}", name, k),
            source: text.into_owned(),
            context: Some(format!(
                "quoted text {k} in {name}{}",
                if *id != NO_TEXT_ID {
                    format!(" (id {id})")
                } else {
                    String::new()
                }
            )),
            encoding: TextEncoding::ShiftJis,
        });
    }
    for (k, (begin, end)) in scanned.speakers.iter().enumerate() {
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&data[*begin..*end]);
        out.push(TextEntry {
            id: format!("{}:s{}", name, k),
            source: text.into_owned(),
            context: Some(format!("speaker {k} in {name}")),
            encoding: TextEncoding::ShiftJis,
        });
    }
    Ok(())
}

/// Same-size splice patch of a DAT script: translations keyed by the ids
/// `dat_text` produced; the patched body re-encrypts with the original seed.
fn patch_dat(data: &[u8], name: &str, translations: &TranslationMap) -> Result<Vec<u8>> {
    let script = decode_dat(data)?;
    let scanned = scan_dat(&script)?;
    let id_prefix = format!("{}:", name);
    if !translations.keys().any(|k| k.starts_with(&id_prefix)) {
        return Ok(data.to_vec());
    }
    let mut patched = script.decrypted.clone();
    for (k, (begin, end, _id)) in scanned.quoted.iter().enumerate() {
        let id = format!("{}:q{}", name, k);
        if let Some(t) = translations.get(&id) {
            splice(&mut patched, *begin, *end, t)?;
        }
    }
    for (k, (begin, end)) in scanned.speakers.iter().enumerate() {
        let id = format!("{}:s{}", name, k);
        if let Some(t) = translations.get(&id) {
            splice(&mut patched, *begin, *end, t)?;
        }
    }
    // re-encrypt (symmetric) and restore the trailing seed byte
    let seed = data[data.len() - 1];
    apply_dat_body(&mut patched, seed);
    let last = patched.len() - 1;
    patched[last] = seed;
    Ok(patched)
}

fn splice(data: &mut [u8], begin: usize, end: usize, translation: &str) -> Result<()> {
    let encoded = TextEncoding::ShiftJis.encode(translation);
    let span = end - begin;
    if encoded.len() > span {
        return Err(VnforgeError::engine(
            "eagls",
            format!(
                "translation is {} bytes, the original span is {span} — \
                 same-size splices only (documented limitation)",
                encoded.len()
            ),
        ));
    }
    data[begin..begin + encoded.len()].copy_from_slice(&encoded);
    for b in &mut data[begin + encoded.len()..end] {
        *b = 0x20; // pad with spaces inside the quoted literal
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

pub struct EaglsAdapter;

impl EaglsAdapter {
    fn open_pair(&self, input: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
        let idx = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let pak_path = pak_sibling(input);
        let pak = std::fs::read(&pak_path).map_err(|e| {
            VnforgeError::io(
                &pak_path,
                std::io::Error::new(
                    e.kind(),
                    format!("the EAGLS .pak sibling of {}: {e}", input.display()),
                ),
            )
        })?;
        Ok((idx, pak))
    }
}

impl EngineAdapter for EaglsAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "eagls"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("same-size DAT text splices only"),
            extract_text: Support::Full,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // The IDX is layout-detected by exact size; the extension is the
        // only cheap heuristic (the reference CLI takes both files
        // explicitly).
        if path.extension().and_then(|e| e.to_str()) == Some("idx") {
            return Some(Detection::heuristic(
                "eagls",
                0.4,
                vec!["`.idx` index naming (paired with a same-stem `.pak`)".into()],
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
        let (idx, pak) = self.open_pair(input)?;
        let arc = parse_idx(&idx, pak.len() as u64)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &arc.entries {
            let start = e.pak_offset as usize;
            let end = start + e.size as usize;
            let bytes = pak
                .get(start..end)
                .ok_or_else(|| bad(e.pak_offset, "entry slice", "out of bounds"))?;
            write_entry(output_dir, &e.name, bytes)?;
            files += 1;
            total_bytes += e.size as u64;
            names.push(e.name.clone());
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: names,
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let (idx, pak) = self.open_pair(input)?;
        let arc = parse_idx(&idx, pak.len() as u64)?;
        let mut out = Vec::new();
        for e in &arc.entries {
            if !e.name.to_lowercase().ends_with(".dat") {
                continue;
            }
            let start = e.pak_offset as usize;
            let end = start + e.size as usize;
            let bytes = pak
                .get(start..end)
                .ok_or_else(|| bad(e.pak_offset, "entry slice", "out of bounds"))?;
            if let Ok(script) = decode_dat(bytes) {
                dat_text(&e.name, &script, &mut out)?;
            }
        }
        Ok(out)
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        _ctx: &OpContext,
    ) -> Result<()> {
        let (idx, pak) = self.open_pair(input)?;
        if translations.is_empty() {
            std::fs::write(output, &idx).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let mut arc = parse_idx(&idx, pak.len() as u64)?;
        let mut new_pak: Vec<u8> = Vec::with_capacity(pak.len());
        let mut any_patched = false;
        for e in &mut arc.entries {
            let start = e.pak_offset as usize;
            let end = start + e.size as usize;
            let stored = pak
                .get(start..end)
                .ok_or_else(|| bad(e.pak_offset, "entry slice", "out of bounds"))?;
            if e.name.to_lowercase().ends_with(".dat") {
                let patched = patch_dat(stored, &e.name, translations)?;
                if patched != stored {
                    any_patched = true;
                    new_pak.extend_from_slice(&patched);
                    e.size = patched.len() as u32;
                    e.pak_offset = (new_pak.len() - patched.len()) as u64;
                    continue;
                }
            }
            new_pak.extend_from_slice(stored);
            e.pak_offset = (new_pak.len() - stored.len()) as u64;
        }
        if !any_patched {
            std::fs::write(output, &idx).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        // Rewrite the affected slots' offset/size fields in the decrypted
        // template (names and empty slots stay verbatim), then re-encrypt.
        let layout = arc.layout;
        let rec = layout.record_size();
        for e in &arc.entries {
            let slot = e.slot * rec;
            let stored_offset = e.pak_offset + PAK_OFFSET_BASE;
            match layout {
                Layout::Rec28 => {
                    arc.table[slot + 20..slot + 24]
                        .copy_from_slice(&(stored_offset as u32).to_le_bytes());
                    arc.table[slot + 24..slot + 28].copy_from_slice(&e.size.to_le_bytes());
                }
                Layout::Rec40 => {
                    arc.table[slot + 24..slot + 32].copy_from_slice(&stored_offset.to_le_bytes());
                    arc.table[slot + 32..slot + 36].copy_from_slice(&e.size.to_le_bytes());
                }
            }
        }
        apply_index_cipher(&mut arc.table, arc.seed);
        let mut out_idx = arc.table.clone();
        out_idx.extend_from_slice(&arc.seed.to_le_bytes());
        std::fs::write(output, out_idx).map_err(|e| VnforgeError::io(output, e))?;
        // The pak sibling of the OUTPUT path gets the rebuilt data.
        let out_pak = pak_sibling(output);
        std::fs::write(&out_pak, &new_pak).map_err(|e| VnforgeError::io(&out_pak, e))?;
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
    fn msvc_rand_known_values() {
        // Reference known-answer: seed 1 → 41, 18467, 6334, 26500, 19169…
        let mut r = MsvcRand::new(1);
        assert_eq!(r.next(), 41);
        assert_eq!(r.next(), 18467);
        assert_eq!(r.next(), 6334);
        assert_eq!(r.next(), 26500);
        assert_eq!(r.next(), 19169);
    }

    #[test]
    fn unpack_entries() {
        let dir = tempfile::tempdir().unwrap();
        let rep = EaglsAdapter
            .unpack(&fixture("game.idx"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let script = std::fs::read(dir.path().join("scenario.dat")).unwrap();
        assert_eq!(script, fixture_dat_bytes());
        assert_eq!(
            std::fs::read(dir.path().join("title.gr")).unwrap().len(),
            16
        );
    }

    fn fixture_dat_bytes() -> Vec<u8> {
        // scenario.dat is stored encrypted; decode for the length check
        let (idx, pak) = read_pair();
        let arc = parse_idx(&idx, pak.len() as u64).unwrap();
        let e = arc
            .entries
            .iter()
            .find(|e| e.name == "scenario.dat")
            .unwrap();
        pak[e.pak_offset as usize..(e.pak_offset + e.size as u64) as usize].to_vec()
    }

    fn read_pair() -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(fixture("game.idx")).unwrap(),
            std::fs::read(fixture("game.pak")).unwrap(),
        )
    }

    #[test]
    fn text_extraction_finds_quoted_and_speakers() {
        let entries = EaglsAdapter.extract_text(&fixture("game.idx")).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.source.contains("こんにちは") || e.source.contains("世界")),
            "got {:?}",
            entries.iter().map(|e| e.source.clone()).collect::<Vec<_>>()
        );
        assert!(entries.iter().any(|e| e.id.ends_with("s0")));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.idx");
        EaglsAdapter
            .repack(&fixture("game.idx"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("game.idx")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn translated_repack_repairs_offsets_and_text() {
        let entries = EaglsAdapter.extract_text(&fixture("game.idx")).unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.id.ends_with("q0") {
                // same-length Japanese translation
                let enc = TextEncoding::ShiftJis.encode(&e.source);
                map.insert(e.id.clone(), "た".repeat(enc.len() / 2));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.idx");
        EaglsAdapter
            .repack(&fixture("game.idx"), &map, &out)
            .unwrap();
        let entries2 = EaglsAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        assert!(entries2.iter().any(|e| e.source.contains("たた")));
        // the whole archive still unpacks
        let rep = EaglsAdapter
            .unpack(&out, dir.path().join("u").as_path())
            .unwrap();
        assert_eq!(rep.files, 3);
    }

    #[test]
    fn corrupt_idx_size_errors_typed() {
        let data = vec![0u8; 100];
        assert!(matches!(
            parse_idx(&data, 0),
            Err(VnforgeError::Parse { .. })
        ));
    }
}
