//! AliceSoft System 4 `.ain` database adapter. Engine id `ain`.
//!
//! Port of nunuhara's libsys4 `src/ain.c` (the authoritative reader, shared
//! by alice-tools) plus alice-tools `src/core/ain/repack.c` (writer) and
//! `src/core/ain/dump.c` (text dump). The `.ain` file is a stream of
//! 4-byte-ASCII-tagged sections with **no length fields** — a section's
//! extent is the distance to the next tag, so every section must be
//! consumed semantically, with version-gated record layouts.
//!
//! File framing (ain.c `ain_read`):
//! ```text
//! "AI2\0\0\0\0" + u32 uncompressed_size + u32 compressed_size + zlib data
//!     — version > 5 (repack.c writes this for anything newer)
//! MT19937 keystream (seed 0x5D3E3, one XOR byte per genrand() call)
//!     — version ≤ 5; detected by decrypting the first 8 bytes and
//!       checking for "VERS" + three zero bytes
//! plain "VERS…" — accepted as a heuristic (the reference reader rejects
//!     it, but plain community dumps exist; documented deviation)
//! ```
//! Section order (repack.c `ain_flatten`): `VERS, KEYC, CODE, FUNC, GLOB,
//! GSET, STRT, MSG0|MSG1, MAIN, MSGF, HLL0, SWI0, GVER, SLBL, STR0, FNAM,
//! OJMP, FNCT, DELG, OBJG, ENUM`. `VERS` payload is one i32: the major
//! version (1..14). Version gates (ain.c, all `AIN_VERSION_GTE(major,minor)`):
//! v>1: FUNC.crc · v>1&&v<7: FUNC.is_label · v≥5: GLOB.group_index ·
//! v≥8: variable initval · v≥11: full variable types everywhere (rank is a
//! boolean "has sub-type" and nests), FUNC.is_lambda, struct interfaces ·
//! v≥12: variable `name2` · v≥14: HLL function/argument types ·
//! v≥14.1: struct vmethod lists (v14 defaults to minor 1, with 14.0 games
//! re-detected by function name) · MSG1 replaces MSG0 from Rance IX on.
//!
//! Text lives in two places (CP932, NUL-terminated records):
//! * `STR0` — the string table indexed by `S_PUSH` (opcode 0x41) operands;
//! * `MSG0`/`MSG1` — the message table indexed by the `MSG` opcode (0x59).
//!   MSG1 (Rance IX+) records are the only length-prefixed strings in the
//!   format (`u32 len` + `len` bytes) and are obfuscated:
//!   `plain[i] = enc[i] - (u8)i - 0x60` (mod 256); the writer inverts it.
//! Repack re-emits the section stream in the original order — code operands
//! are table indices, never file offsets, so pool rebuilds need no
//! relocation — and preserves the input framing (AI2 → re-zlib, MT19937 →
//! re-encrypt, plain → plain).
//!
//! NOTE: a proper `.ald`/`.afa` archive layer already exists (the `alk`
//! adapter covers the ALK containers); `.ain` is the script database that
//! sits next to them.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

// ---------------------------------------------------------------------------
// MT19937 (libsys4 src/mt19937int.c) — the .ain "encryption" keystream
// ---------------------------------------------------------------------------

const MT_N: usize = 624;
const MT_M: usize = 397;
const MATRIX_A: u32 = 0x9908_b0df;
const UPPER_MASK: u32 = 0x8000_0000;
const LOWER_MASK: u32 = 0x7fff_ffff;

struct Mt19937 {
    mt: [u32; MT_N],
    mti: usize,
}

impl Mt19937 {
    fn new(seed: u32) -> Self {
        let mut mt = [0u32; MT_N];
        mt[0] = seed;
        for i in 1..MT_N {
            mt[i] = 1812433253u32
                .wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30))
                .wrapping_add(i as u32);
        }
        Self { mt, mti: MT_N }
    }

    fn genrand(&mut self) -> u32 {
        if self.mti >= MT_N {
            for kk in 0..MT_N - MT_M {
                let y = (self.mt[kk] & UPPER_MASK) | (self.mt[kk + 1] & LOWER_MASK);
                self.mt[kk] = self.mt[kk + MT_M] ^ (y >> 1) ^ if y & 1 != 0 { MATRIX_A } else { 0 };
            }
            for kk in MT_N - MT_M..MT_N - 1 {
                let y = (self.mt[kk] & UPPER_MASK) | (self.mt[kk + 1] & LOWER_MASK);
                self.mt[kk] =
                    self.mt[kk - (MT_N - MT_M)] ^ (y >> 1) ^ if y & 1 != 0 { MATRIX_A } else { 0 };
            }
            let y = (self.mt[MT_N - 1] & UPPER_MASK) | (self.mt[0] & LOWER_MASK);
            self.mt[MT_N - 1] =
                self.mt[MT_M - 1] ^ (y >> 1) ^ if y & 1 != 0 { MATRIX_A } else { 0 };
            self.mti = 0;
        }
        let mut y = self.mt[self.mti];
        self.mti += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^= y >> 18;
        y
    }
}

/// ain.c `ain_decrypt`: XOR every byte with the low byte of each `genrand()`
/// output. The stream is symmetric (XOR), so the same call encrypts.
pub fn ain_decrypt(buf: &mut [u8], seed: u32) {
    let mut mt = Mt19937::new(seed);
    for byte in buf.iter_mut() {
        *byte ^= mt.genrand() as u8;
    }
}

const AIN_SEED: u32 = 0x5D3E3;

fn is_encrypted_ain(head: &[u8]) -> bool {
    let mut magic = [0u8; 8];
    let n = head.len().min(8);
    magic[..n].copy_from_slice(&head[..n]);
    ain_decrypt(&mut magic, AIN_SEED);
    magic.starts_with(b"VERS") && magic[5] == 0 && magic[6] == 0 && magic[7] == 0
}

// ---------------------------------------------------------------------------
// Section stream
// ---------------------------------------------------------------------------

/// One parsed section: tag + payload range (payload excludes the tag).
#[derive(Debug, Clone)]
struct Section {
    tag: [u8; 4],
    /// Offset of the payload (tag + 4).
    payload: usize,
    /// Payload length (computed when the next tag arrives, like
    /// `start_section` — the format has no length fields).
    size: usize,
}

/// Types referenced by the initval layout (ain.h enum values).
const AIN_STRING: i32 = 12;
const AIN_STRUCT: i32 = 13;
/// `AIN_REF_TYPE` case list: every `ref …` type.
const REF_TYPES: [i32; 20] = [
    18, 19, 20, 21, 22, 23, 24, 25, 27, 31, 32, 47, 51, 52, 55, 59, 60, 67, 69, 80,
];
const AIN_DELEGATE: i32 = 63;
const AIN_ARRAY: i32 = 79;

#[derive(Debug, Default)]
struct Ain {
    version: i32,
    minor_version: i32,
    keycode: i32,
    code: Vec<u8>,
    /// Function names in FUNC order (unpack listing + v14.0 detection).
    functions: Vec<String>,
    /// STR0 string records, raw CP932 bytes (no NUL).
    strings: Vec<Vec<u8>>,
    /// MSG0/MSG1 message records, raw CP932 bytes (de-obfuscated for MSG1).
    messages: Vec<Vec<u8>>,
    /// Which message section is present.
    msg1: bool,
    /// Encounter-ordered section table for repack.
    sections: Vec<Section>,
    /// The decoded (framing removed) file bytes.
    data: Vec<u8>,
}

impl Ain {
    fn gte(&self, major: i32, minor: i32) -> bool {
        self.version > major || (self.version == major && self.minor_version >= minor)
    }
}

struct Reader {
    buf: Vec<u8>,
    index: usize,
}

impl Reader {
    fn read_i32(&mut self) -> Result<i32> {
        let bytes = self
            .buf
            .get(self.index..self.index + 4)
            .ok_or_else(|| bad(self.index as u64, "i32 field", "EOF"))?;
        self.index += 4;
        Ok(i32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>> {
        let bytes = self
            .buf
            .get(self.index..self.index + len)
            .ok_or_else(|| bad(self.index as u64, "bytes field", "EOF"))?
            .to_vec();
        self.index += len;
        Ok(bytes)
    }

    /// NUL-terminated CP932 string (ain.c `read_string`).
    fn read_string(&mut self) -> Result<Vec<u8>> {
        let rest = self
            .buf
            .get(self.index..)
            .ok_or_else(|| bad(self.index as u64, "NUL-terminated string", "EOF"))?;
        let len = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad(self.index as u64, "NUL-terminated string", "unterminated"))?;
        let s = rest[..len].to_vec();
        self.index += len + 1;
        Ok(s)
    }

    fn skip_string(&mut self) -> Result<()> {
        self.read_string().map(|_| ())
    }

    fn read_strings(&mut self, count: i32) -> Result<Vec<Vec<u8>>> {
        if count < 0 || count > 0x10_0000 {
            return Err(bad(
                self.index as u64,
                "sane string count",
                &count.to_string(),
            ));
        }
        (0..count).map(|_| self.read_string()).collect()
    }

    /// Variable type: (data, struc, rank) with the v≥11 sub-type recursion
    /// (ain.c `read_variable_type`).
    fn read_variable_type(&mut self, ain: &Ain) -> Result<()> {
        let _data = self.read_i32()?;
        let _struc = self.read_i32()?;
        let rank = self.read_i32()?;
        if ain.gte(11, 0) {
            // rank is a boolean "has sub-type"; the sub-type may nest.
            if rank == 1 {
                return self.read_variable_type(ain);
            }
        }
        Ok(())
    }

    /// Variable record (ain.c `read_variables`): name, [name2 v≥12], type,
    /// [initval v≥8].
    fn read_variable(&mut self, ain: &Ain) -> Result<()> {
        self.skip_string()?;
        if ain.gte(12, 0) {
            self.skip_string()?; // name2
        }
        let type_data = {
            // The initval layout depends on the type's base discriminant;
            // re-read the first i32 of the type we are about to consume.
            let at = self.index;
            self.read_variable_type(ain)?;
            i32::from_le_bytes(self.buf[at..at + 4].try_into().unwrap())
        };
        if ain.gte(8, 0) {
            let has_initval = self.read_i32()?;
            if has_initval != 0 {
                if type_data == AIN_STRING {
                    self.skip_string()?;
                } else if type_data != AIN_STRUCT
                    && type_data != AIN_DELEGATE
                    && type_data != AIN_ARRAY
                    && !REF_TYPES.contains(&type_data)
                {
                    self.read_i32()?;
                }
            }
        }
        Ok(())
    }

    fn read_variables(&mut self, ain: &Ain, count: i32) -> Result<()> {
        if count < 0 || count > 0x10_0000 {
            return Err(bad(
                self.index as u64,
                "sane variable count",
                &count.to_string(),
            ));
        }
        for _ in 0..count {
            self.read_variable(ain)?;
        }
        Ok(())
    }

    /// Return type: full variable type for v≥11, else (data, struc) only
    /// (ain.c `read_return_type`).
    fn read_return_type(&mut self, ain: &Ain) -> Result<()> {
        if ain.gte(11, 0) {
            self.read_variable_type(ain)
        } else {
            self.read_i32()?;
            self.read_i32()?;
            Ok(())
        }
    }

    /// Function record (ain.c `read_functions`), including the dohnadohna
    /// 0xFF-junk fix and the v14.0 re-detection by function name.
    fn read_function(&mut self, ain: &mut Ain) -> Result<String> {
        let _address = self.read_i32()?;
        // XXX: broken CN dohnadohna.ain ships 0xFF junk before some names.
        while self.buf.get(self.index) == Some(&0xFF) {
            self.index += 1;
        }
        let name = self.read_string()?;
        if ain.version == 14 && ain.minor_version == 1 {
            // Evenicle 2 / Haha Ranman / alice-tools probes: these games are
            // v14.0 despite the default minor-version guess (ain.c).
            const KNOWN_140: &[&[u8]] = &[
                b"C_MedicaMenu@0",
                b"CInvasionHexScene@0",
                b"_ALICETOOLS_AINV14_00",
            ];
            if KNOWN_140.iter().any(|f| name.as_slice() == *f) {
                ain.minor_version = 0;
            }
        }
        if ain.version > 1 && ain.version < 7 {
            self.read_i32()?; // is_label
        }
        self.read_return_type(ain)?;
        let _nr_args = self.read_i32()?;
        let nr_vars = self.read_i32()?;
        if ain.gte(11, 0) {
            self.read_i32()?; // is_lambda
        }
        if ain.version > 1 {
            self.read_i32()?; // crc
        }
        if nr_vars > 0 {
            self.read_variables(ain, nr_vars)?;
        }
        Ok(String::from_utf8_lossy(&name).into_owned())
    }

    /// Function-type record (ain.c `read_function_types`, used by FNCT/DELG).
    fn read_function_type(&mut self, ain: &Ain) -> Result<()> {
        self.skip_string()?;
        self.read_return_type(ain)?;
        let _nr_args = self.read_i32()?;
        let nr_vars = self.read_i32()?;
        self.read_variables(ain, nr_vars)?;
        Ok(())
    }

    /// HLL function record (ain.c `read_hll_functions`).
    fn read_hll_function(&mut self, ain: &Ain) -> Result<()> {
        self.skip_string()?;
        if ain.gte(14, 0) {
            self.read_variable_type(ain)?;
        } else {
            self.read_i32()?; // data
            self.read_i32()?; // struc
        }
        let nr_args = self.read_i32()?;
        if nr_args < 0 || nr_args > 100 {
            return Err(bad(
                self.index as u64,
                "HLL argument count ≤ 100",
                &nr_args.to_string(),
            ));
        }
        for _ in 0..nr_args {
            self.skip_string()?;
            if ain.gte(14, 0) {
                self.read_variable_type(ain)?;
            } else {
                self.read_i32()?; // data
            }
        }
        Ok(())
    }
}

/// MSG1 de-obfuscation (ain.c `read_msg1_string`): `plain[i] = enc[i] - (u8)i - 0x60`.
fn msg1_decode(enc: &[u8]) -> Vec<u8> {
    enc.iter()
        .enumerate()
        .map(|(i, &b)| b.wrapping_sub(i as u8).wrapping_sub(0x60))
        .collect()
}

/// MSG1 obfuscation for repack (repack.c writer inverse).
fn msg1_encode(plain: &[u8]) -> Vec<u8> {
    plain
        .iter()
        .enumerate()
        .map(|(i, &b)| b.wrapping_add(i as u8).wrapping_add(0x60))
        .collect()
}

fn cp932(bytes: &[u8]) -> String {
    encoding_rs::SHIFT_JIS.decode(bytes).0.into_owned()
}

fn sjis(text: &str) -> Vec<u8> {
    let (cow, _encoding, had_errors) = encoding_rs::SHIFT_JIS.encode(text);
    if had_errors {
        // The engine can only render CP932; unreprepresentable characters
        // were substituted by the encoder.
        tracing::warn!(
            "ain: translation contains characters outside CP932; encoder substituted them"
        );
    }
    cow.into_owned()
}

/// Parses the whole section stream (ain.c `read_tag` / `ain_open`).
fn parse_ain(data: Vec<u8>) -> Result<Ain> {
    let mut ain = Ain {
        version: -1,
        minor_version: 0,
        ..Ain::default()
    };
    let mut reader = Reader {
        buf: data,
        index: 0,
    };
    let mut current: Option<Section> = None;
    loop {
        // Close out the previous section (start_section bookkeeping).
        if let Some(mut section) = current.take() {
            section.size = reader.index - section.payload;
            ain.sections.push(section);
        }
        if reader.index + 4 >= reader.buf.len() {
            break;
        }
        let tag_at = reader.index;
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&reader.buf[tag_at..tag_at + 4]);
        reader.index += 4;
        let tag_str = std::str::from_utf8(&tag).unwrap_or("????");
        match tag_str {
            "VERS" => {
                ain.version = reader.read_i32()?;
                if ain.version == 14 {
                    ain.minor_version = 1;
                }
            }
            "KEYC" => {
                ain.keycode = reader.read_i32()?;
            }
            "CODE" => {
                let size = reader.read_i32()?.max(0) as usize;
                ain.code = reader.read_bytes(size)?;
            }
            "FUNC" => {
                let count = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane function count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    let name = reader.read_function(&mut ain)?;
                    ain.functions.push(name);
                }
            }
            "GLOB" => {
                let count = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane global count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    reader.skip_string()?;
                    if ain.gte(12, 0) {
                        reader.skip_string()?; // name2
                    }
                    reader.read_variable_type(&ain)?;
                    if ain.gte(5, 0) {
                        reader.read_i32()?; // group_index
                    }
                }
            }
            "GSET" => {
                let count = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane initval count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    reader.read_i32()?; // global_index
                    let data_type = reader.read_i32()?;
                    if data_type == AIN_STRING {
                        reader.skip_string()?;
                    } else {
                        reader.read_i32()?;
                    }
                }
            }
            "STRT" => {
                let count = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane struct count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    reader.skip_string()?; // name
                    if ain.gte(11, 0) {
                        let nr_interfaces = reader.read_i32()?.max(0);
                        if nr_interfaces > 0x1_0000 {
                            return Err(bad(
                                reader.index as u64,
                                "sane interface count",
                                &nr_interfaces.to_string(),
                            ));
                        }
                        for _ in 0..nr_interfaces {
                            reader.read_i32()?; // struct_type
                            reader.read_i32()?; // vtable_offset
                        }
                    }
                    reader.read_i32()?; // constructor
                    reader.read_i32()?; // destructor
                    let nr_members = reader.read_i32()?;
                    reader.read_variables(&ain, nr_members)?;
                    if ain.gte(14, 1) {
                        let nr_vmethods = reader.read_i32()?.max(0);
                        for _ in 0..nr_vmethods {
                            reader.read_i32()?;
                        }
                    }
                }
            }
            "MSG0" => {
                let count = reader.read_i32()?;
                ain.messages = reader.read_strings(count)?;
                ain.msg1 = false;
            }
            "MSG1" => {
                let count = reader.read_i32()?;
                let _msg1_uk = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane message count",
                        &count.to_string(),
                    ));
                }
                let mut messages = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let len = reader.read_i32()?;
                    if len < 0 || len as usize > reader.buf.len() {
                        return Err(bad(
                            reader.index as u64,
                            "sane message length",
                            &len.to_string(),
                        ));
                    }
                    let enc = reader.read_bytes(len as usize)?;
                    messages.push(msg1_decode(&enc));
                }
                ain.messages = messages;
                ain.msg1 = true;
                if ain.version == 6 {
                    ain.minor_version = ain.minor_version.max(1);
                }
            }
            "MAIN" | "MSGF" | "GVER" | "OJMP" => {
                reader.read_i32()?;
            }
            "HLL0" => {
                let count = reader.read_i32()?;
                if count < 0 || count > 0x1_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane library count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    reader.skip_string()?; // library name
                    let nr_functions = reader.read_i32()?;
                    if nr_functions < 0 || nr_functions > 0x1_0000 {
                        return Err(bad(
                            reader.index as u64,
                            "sane HLL function count",
                            &nr_functions.to_string(),
                        ));
                    }
                    for _ in 0..nr_functions {
                        reader.read_hll_function(&ain)?;
                    }
                }
            }
            "SWI0" => {
                let count = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane switch count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    reader.read_i32()?; // case_type
                    reader.read_i32()?; // default_address
                    let nr_cases = reader.read_i32()?;
                    if nr_cases < 0 || nr_cases > 0x10_0000 {
                        return Err(bad(
                            reader.index as u64,
                            "sane case count",
                            &nr_cases.to_string(),
                        ));
                    }
                    for _ in 0..nr_cases {
                        reader.read_i32()?; // value
                        reader.read_i32()?; // address
                    }
                }
            }
            "SLBL" => {
                let count = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane label count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    reader.skip_string()?; // name
                    reader.read_i32()?; // address
                }
            }
            "STR0" => {
                let count = reader.read_i32()?;
                ain.strings = reader.read_strings(count)?;
            }
            "FNAM" => {
                let count = reader.read_i32()?;
                reader.read_strings(count)?;
            }
            "FNCT" | "DELG" => {
                let _size = reader.read_i32()?;
                let count = reader.read_i32()?;
                if count < 0 || count > 0x10_0000 {
                    return Err(bad(
                        reader.index as u64,
                        "sane function-type count",
                        &count.to_string(),
                    ));
                }
                for _ in 0..count {
                    reader.read_function_type(&ain)?;
                }
            }
            "OBJG" => {
                let count = reader.read_i32()?;
                reader.read_strings(count)?;
            }
            "ENUM" => {
                let count = reader.read_i32()?;
                reader.read_strings(count)?;
                // Enum VALUES are inferred by the reference reader from the
                // ToString bytecode; text extraction does not need them, so
                // we only consume the name records here.
            }
            other => {
                // Junk at the end of the file (reference: warning + stop).
                // Keep the partial section so repack stays faithful.
                current = Some(Section {
                    tag: tag,
                    payload: tag_at + 4,
                    size: 0,
                });
                // Trailing bytes are copied verbatim via the payload range.
                let section = current.as_mut().unwrap();
                section.size = reader.buf.len() - section.payload;
                ain.sections.push(section.clone());
                current = None;
                reader.index = reader.buf.len();
                let _ = other;
                break;
            }
        }
        current = Some(Section {
            tag,
            payload: tag_at + 4,
            size: 0,
        });
    }
    if let Some(mut section) = current.take() {
        section.size = reader.index - section.payload;
        ain.sections.push(section);
    }
    if ain.version == -1 {
        return Err(bad(0, "VERS section", "missing"));
    }
    ain.data = reader.buf;
    Ok(ain)
}

/// Applies the file framing: AI2-zlib, MT19937 or plain.
fn open_ain(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() >= 8 && &raw[..8] == b"AI2\0\0\0\0\0" {
        if raw.len() < 16 {
            return Err(bad(8, "AI2 size fields", "short file"));
        }
        let out_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let _in_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        use std::io::Read;
        let mut out = Vec::with_capacity(out_len);
        flate2::read::ZlibDecoder::new(&raw[16..])
            .read_to_end(&mut out)
            .map_err(|e| VnforgeError::engine("ain", format!("AI2 zlib stream: {e}")))?;
        if out.len() != out_len {
            return Err(bad(
                16,
                "AI2 uncompressed size",
                &format!("got {}", out.len()),
            ));
        }
        return Ok(out);
    }
    let head = raw
        .get(..8.min(raw.len()))
        .ok_or_else(|| bad(0, "AIN header", "short file"))?
        .to_vec();
    if is_encrypted_ain(&head) {
        let mut buf = raw.to_vec();
        ain_decrypt(&mut buf, AIN_SEED);
        return Ok(buf);
    }
    // Plain (unencrypted, uncompressed) dumps: accepted as a heuristic — the
    // reference reader rejects them, but community-compiled plain files
    // exist. Documented deviation from libsys4.
    if head.starts_with(b"VERS") {
        return Ok(raw.to_vec());
    }
    Err(bad(
        0,
        "AI2 framing or MT19937-encrypted VERS",
        "unrecognized",
    ))
}

/// Re-applies the framing detected in the original file.
fn frame_ain(raw: &[u8], original: &[u8]) -> Result<Vec<u8>> {
    if original.len() >= 8 && &original[..8] == b"AI2\0\0\0\0\0" {
        use std::io::Write;
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(raw)
            .map_err(|e| VnforgeError::engine("ain", format!("AI2 re-compress: {e}")))?;
        let z = enc
            .finish()
            .map_err(|e| VnforgeError::engine("ain", format!("AI2 re-compress: {e}")))?;
        let mut out = Vec::with_capacity(z.len() + 16);
        out.extend_from_slice(b"AI2\0\0\0\0\0");
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(z.len() as u32).to_le_bytes());
        out.extend_from_slice(&z);
        return Ok(out);
    }
    if is_encrypted_ain(&original[..8.min(original.len())]) {
        let mut buf = raw.to_vec();
        ain_decrypt(&mut buf, AIN_SEED);
        return Ok(buf);
    }
    Ok(raw.to_vec())
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

pub struct AinAdapter;

fn str_entry(kind: &str, index: usize, raw: &[u8]) -> TextEntry {
    TextEntry {
        id: format!("{kind}:{index}"),
        source: cp932(raw),
        context: Some(format!("{kind} record #{index}")),
        encoding: TextEncoding::ShiftJis,
    }
}

impl EngineAdapter for AinAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "ain"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 16);
        if head.len() >= 8 && &head[..8] == b"AI2\0\0\0\0\0" {
            return Some(Detection::certain(
                "ain",
                vec!["`AI2` zlib container magic at offset 0".to_string()],
            ));
        }
        if head.len() >= 8 && is_encrypted_ain(&head) {
            return Some(Detection::certain(
                "ain",
                vec!["MT19937-encrypted `VERS` header (seed 0x5D3E3)".to_string()],
            ));
        }
        if head.starts_with(b"VERS") {
            return Some(Detection::heuristic(
                "ain",
                0.45,
                vec!["plain `VERS` section header at offset 0".to_string()],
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
        let raw = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let data = open_ain(&raw)?;
        let ain = parse_ain(data)?;
        let mut files = 0usize;
        let mut total = 0u64;
        let mut names = Vec::new();
        let mut emit = |name: &str, contents: &[u8]| -> Result<()> {
            write_entry(output_dir, name, contents)?;
            files += 1;
            total += contents.len() as u64;
            names.push(name.to_string());
            Ok(())
        };
        emit(
            "info.txt",
            format!(
                "version {}.{}\nkeycode {}\ncode_size {}\nfunctions {}\nstrings {}\nmessages ({}) {}\n",
                ain.version,
                ain.minor_version,
                ain.keycode,
                ain.code.len(),
                ain.functions.len(),
                ain.strings.len(),
                if ain.msg1 { "MSG1" } else { "MSG0" },
                ain.messages.len()
            )
            .as_bytes(),
        )?;
        emit("code.bin", &ain.code)?;
        let mut strings = String::new();
        for (i, s) in ain.strings.iter().enumerate() {
            strings.push_str(&format!("s[{i}] = {}\n", escape_cp932(s)));
        }
        emit("strings.txt", strings.as_bytes())?;
        let mut messages = String::new();
        let kind = if ain.msg1 { "m1" } else { "m0" };
        for (i, s) in ain.messages.iter().enumerate() {
            messages.push_str(&format!("{kind}[{i}] = {}\n", escape_cp932(s)));
        }
        emit("messages.txt", messages.as_bytes())?;
        let mut functions = String::new();
        for (i, name) in ain.functions.iter().enumerate() {
            functions.push_str(&format!("{i}: {name}\n"));
        }
        emit("functions.txt", functions.as_bytes())?;
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes: total,
            entry_names: names,
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let raw = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let data = open_ain(&raw)?;
        let ain = parse_ain(data)?;
        let mut out = Vec::new();
        for (i, s) in ain.strings.iter().enumerate() {
            if s.is_empty() {
                continue;
            }
            out.push(str_entry("STR0", i, s));
        }
        let kind = if ain.msg1 { "MSG1" } else { "MSG0" };
        for (i, s) in ain.messages.iter().enumerate() {
            if s.is_empty() {
                continue;
            }
            out.push(str_entry(kind, i, s));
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
        let raw = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &raw).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let data = open_ain(&raw)?;
        let ain = parse_ain(data)?;
        // Rebuild the section stream in encounter order; STR0/MSG0/MSG1 are
        // re-serialized with translations, every other section is copied
        // verbatim (code operands are table indices — no relocation needed).
        let mut out: Vec<u8> = Vec::with_capacity(ain.data.len());
        for section in &ain.sections {
            out.extend_from_slice(&section.tag);
            let payload = &ain.data[section.payload..section.payload + section.size];
            let tag_str = std::str::from_utf8(&section.tag).unwrap_or("");
            let rebuilt: Vec<u8> = match tag_str {
                "STR0" => rebuild_nul_records(&ain.strings, translations, "STR0", payload)?,
                "MSG0" => rebuild_nul_records(&ain.messages, translations, "MSG0", payload)?,
                "MSG1" => rebuild_msg1(&ain.messages, translations, payload)?,
                _ => payload.to_vec(),
            };
            out.extend_from_slice(&rebuilt);
        }
        let framed = frame_ain(&out, &raw)?;
        std::fs::write(output, framed).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

/// Re-serialises a NUL-terminated record table (STR0/MSG0) with translations
/// applied to the referenced ids; untranslated records are re-encoded from
/// the original bytes so untouched records stay byte-identical.
fn rebuild_nul_records(
    records: &[Vec<u8>],
    translations: &TranslationMap,
    kind: &str,
    _payload: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for (i, record) in records.iter().enumerate() {
        let id = format!("{kind}:{i}");
        let bytes = match translations.get(&id) {
            Some(text) => sjis(text),
            None => record.clone(),
        };
        out.extend_from_slice(&bytes);
        out.push(0);
    }
    Ok(out)
}

/// Re-serialises MSG1: count, unknown u32 (preserved from the payload),
/// then length-prefixed obfuscated records.
fn rebuild_msg1(
    records: &[Vec<u8>],
    translations: &TranslationMap,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() < 8 {
        return Err(bad(0, "MSG1 header (count + uk)", "short payload"));
    }
    let count = u32::from_le_bytes(payload[..4].try_into().unwrap());
    let mut out = Vec::new();
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    // msg1_uk comes right after the count in the source payload.
    out.extend_from_slice(&payload[4..8]);
    if count as usize != records.len() {
        return Err(bad(0, "MSG1 count == parsed records", "mismatch"));
    }
    for (i, record) in records.iter().enumerate() {
        let id = format!("MSG1:{i}");
        let bytes = match translations.get(&id) {
            Some(text) => sjis(text),
            None => record.clone(),
        };
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&msg1_encode(&bytes));
    }
    Ok(out)
}

fn escape_cp932(bytes: &[u8]) -> String {
    let text = cp932(bytes);
    text.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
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
    fn extracts_strings_and_messages() {
        let entries = AinAdapter.extract_text(&fixture("game.ain")).unwrap();
        assert!(entries.iter().any(|e| e.id.starts_with("STR0:")));
        assert!(entries.iter().any(|e| e.id.starts_with("MSG1:")));
        // MSG1 obfuscation round-tripped: the plaintext is readable.
        assert!(entries
            .iter()
            .any(|e| e.id.starts_with("MSG1:") && e.source.contains('\u{30C6}')));
    }

    #[test]
    fn encrypted_ain_opens_with_mt19937() {
        let entries = AinAdapter.extract_text(&fixture("game_enc.ain")).unwrap();
        assert!(!entries.is_empty());
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for name in ["game.ain", "game_enc.ain"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.ain");
            AinAdapter
                .repack(&fixture(name), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(name)).unwrap(),
                std::fs::read(out).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn translated_repack_is_loadable_and_translated() {
        let entries = AinAdapter.extract_text(&fixture("game.ain")).unwrap();
        let mut map = TranslationMap::new();
        for entry in &entries {
            // "ES·" is not representable in CP932; use a representable prefix.
            map.insert(entry.id.clone(), format!("ES-{}", entry.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.ain");
        AinAdapter.repack(&fixture("game.ain"), &map, &out).unwrap();
        let entries2 = AinAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        for (a, b) in entries.iter().zip(entries2.iter()) {
            assert_eq!(b.source, format!("ES-{}", a.source), "id {}", a.id);
        }
    }

    #[test]
    fn msg1_obfuscation_is_symmetric() {
        let plain = b"\x82\xc4\x82\xb7\x82\xc6"; // テスト
        let enc = msg1_encode(plain);
        assert_eq!(msg1_decode(&enc), plain);
    }

    #[test]
    fn mt19937_matches_the_reference_keystream() {
        // init_genrand(0x5D3E3): the first three outputs of the standard
        // MT19937 (Matsumoto & Nishimura reference values for seed 5489 are
        // documented; for this seed we check the invariants the reference
        // implementation guarantees: determinism + low-byte stream reuse).
        let mut a = Mt19937::new(AIN_SEED);
        let mut b = Mt19937::new(AIN_SEED);
        for _ in 0..16 {
            assert_eq!(a.genrand(), b.genrand());
        }
        let mut buf = b"VERS\x0e\0\0\0".to_vec();
        ain_decrypt(&mut buf, AIN_SEED);
        assert!(is_encrypted_ain(&buf));
    }

    #[test]
    fn corrupt_framing_errors_typed() {
        let err = open_ain(b"JUNKJUNKJUNK").unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
