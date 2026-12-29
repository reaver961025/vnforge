//! Per-engine capability reporting for UIs.
//!
//! The types here are deliberately engine-agnostic — core still knows
//! nothing about any concrete engine. Adapters fill in the values (see
//! each `EngineAdapter::capabilities` impl); this is the machine-readable
//! version of the README engine table's unpack/repack/text columns plus
//! the "when do I need a key?" column of the encrypted-archives section.

/// How completely an operation is supported by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// Fully implemented and round-trip tested.
    Full,
    /// Implemented with the described limitation.
    Partial(&'static str),
    /// Not implemented; invoking it returns a typed `Unsupported` error.
    Unsupported,
}

/// The expected shape of a key's value (how a UI should render the input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFormat {
    /// Free-form text (scheme name, password, game id, ...).
    Text,
    /// Hex-encoded bytes (byte count defined per key by the adapter).
    HexBytes,
    /// Path to a file on disk.
    FilePath,
    /// Exactly one of the listed values.
    Choice(Vec<&'static str>),
}

/// One configurable per-game key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySpec {
    /// The `VNFORGE_*` name — both the historical environment variable and
    /// the [`crate::EngineOptions`] lookup name.
    pub name: &'static str,
    /// What the key is, and **when** it is needed (only conditional keys
    /// are listed; unconditional ones do not exist in vnforge).
    pub description: &'static str,
    pub format: KeyFormat,
}

/// What an adapter can do. Returned by `EngineAdapter::capabilities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    pub unpack: Support,
    pub repack: Support,
    pub extract_text: Support,
    /// Only the *conditional* keys (engines list a key here only when some
    /// inputs need it); each [`KeySpec::description`] states when.
    pub required_keys: Vec<KeySpec>,
}

impl Capabilities {
    /// All three operations fully supported, no keys needed.
    pub fn full() -> Self {
        Self {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: Vec::new(),
        }
    }
}

impl Default for Capabilities {
    fn default() -> Self {
        Self::full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_helper_matches_fields() {
        let caps = Capabilities::full();
        assert_eq!(caps.unpack, Support::Full);
        assert_eq!(caps.repack, Support::Full);
        assert_eq!(caps.extract_text, Support::Full);
        assert!(caps.required_keys.is_empty());
        assert_eq!(Capabilities::default(), caps);
    }

    #[test]
    fn partial_and_choice_carry_their_payload() {
        let caps = Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("verbatim-only"),
            extract_text: Support::Unsupported,
            required_keys: vec![KeySpec {
                name: "VNFORGE_X_CODEC",
                description: "string-pool codec, needed only for .ss scenes",
                format: KeyFormat::Choice(vec!["xor", "plain"]),
            }],
        };
        assert_eq!(caps.repack, Support::Partial("verbatim-only"));
        assert_eq!(caps.extract_text, Support::Unsupported);
        assert_eq!(
            caps.required_keys[0].format,
            KeyFormat::Choice(vec!["xor", "plain"])
        );
    }
}
