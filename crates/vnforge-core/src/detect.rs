//! Probing helpers (the `Detection` model itself lives in `engine.rs`).

/// Read at most `n` bytes from the start of a file for probing purposes.
/// Errors are surfaced as empty buffers so probing never fails hard.
pub fn probe_prefix(path: &std::path::Path, n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    match std::fs::File::open(path) {
        Ok(mut f) => match f.read(&mut buf) {
            Ok(read) => {
                buf.truncate(read);
                buf
            }
            Err(_) => Vec::new(),
        },
        Err(_) => Vec::new(),
    }
}

/// Convenience: does the buffer start with `magic`?
pub fn starts_with(data: &[u8], magic: &[u8]) -> bool {
    data.len() >= magic.len() && &data[..magic.len()] == magic
}
