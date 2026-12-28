//! Key prompt dialog state, built from an engine's `Capabilities`.
//!
//! The dialog renders one input per conditional `KeySpec`; the value the
//! user resolves goes back into `EngineOptions` under the same
//! `VNFORGE_*` name the adapters read — the same variable the
//! `MissingKey` error names, so the round trip is exact.

use vnforge_core::{Capabilities, EngineOptions, KeyFormat, KeySpec};

use crate::state::Retry;

/// One key input in the dialog. Owns plain `String`s (a fallback prompt
/// has a non-`'static` hint, so `KeySpec` cannot be stored as-is).
pub struct KeyPrompt {
    /// The `VNFORGE_*` variable name.
    pub name: String,
    /// What the key is and when it is needed.
    pub description: String,
    pub format: KeyFormat,
    /// Value typed by the user (Text / HexBytes / FilePath formats).
    pub value: String,
    /// Selected option for the `Choice` format.
    pub choice: usize,
}

impl KeyPrompt {
    fn from_spec(spec: &KeySpec) -> Self {
        Self {
            name: spec.name.to_owned(),
            description: spec.description.to_owned(),
            format: spec.format.clone(),
            value: String::new(),
            choice: 0,
        }
    }

    /// The value the user resolved: the chosen option text for `Choice`,
    /// the trimmed input otherwise (`None` while empty).
    pub fn resolved_value(&self) -> Option<String> {
        match &self.format {
            KeyFormat::Choice(options) => options.get(self.choice).map(|s| (*s).to_owned()),
            _ => {
                let v = self.value.trim();
                if v.is_empty() {
                    None
                } else {
                    Some(v.to_owned())
                }
            }
        }
    }
}

/// Modal state asking for the engine's conditional keys.
pub struct KeyDialog {
    pub engine: &'static str,
    pub prompts: Vec<KeyPrompt>,
    pub retry: Retry,
}

impl KeyDialog {
    /// Build the form from the engine's declared conditional keys.
    pub fn new(engine: &'static str, capabilities: &Capabilities, retry: Retry) -> Self {
        Self {
            engine,
            prompts: capabilities
                .required_keys
                .iter()
                .map(KeyPrompt::from_spec)
                .collect(),
            retry,
        }
    }

    /// Defensive fallback for a `MissingKey` variable the capabilities
    /// did not declare (adapter/capabilities drift): a plain text input.
    pub fn with_fallback(
        engine: &'static str,
        variable: &'static str,
        hint: &str,
        retry: Retry,
    ) -> Self {
        Self {
            engine,
            prompts: vec![KeyPrompt {
                name: variable.to_owned(),
                description: hint.to_owned(),
                format: KeyFormat::Text,
                value: String::new(),
                choice: 0,
            }],
            retry,
        }
    }

    /// All prompts resolved (a `Retry::Job` is re-run only when ready).
    pub fn is_ready(&self) -> bool {
        self.prompts.iter().all(|p| p.resolved_value().is_some())
    }

    /// Fold the resolved values into the running options.
    pub fn apply(&self, options: EngineOptions) -> EngineOptions {
        self.prompts
            .iter()
            .filter_map(|p| p.resolved_value().map(|v| (p.name.clone(), v)))
            .fold(options, |acc, (name, value)| acc.with(&name, &value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Job;
    use crate::state::Retry;
    use std::path::PathBuf;
    use vnforge_core::EngineAdapter;

    fn siglus_caps() -> Capabilities {
        vnforge_engines::siglus::SiglusAdapter.capabilities()
    }

    #[test]
    fn built_from_capabilities_with_choice() {
        let retry = Retry::Preview { index: 0 };
        let dialog = KeyDialog::new("siglus", &siglus_caps(), retry);
        assert_eq!(dialog.prompts.len(), 3);
        let names: Vec<&str> = dialog.prompts.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"VNFORGE_SIGLUS_EXE_KEY"));
        assert!(names.contains(&"VNFORGE_SIGLUS_SCENE_KEY"));
        assert!(names.contains(&"VNFORGE_SIGLUS_STRING_CODEC"));
        // Choice prompts resolve immediately (default option); text ones
        // need input.
        assert!(!dialog.is_ready());
        let codec = dialog
            .prompts
            .iter()
            .find(|p| p.name == "VNFORGE_SIGLUS_STRING_CODEC")
            .unwrap();
        assert_eq!(
            codec.resolved_value().as_deref(),
            Some("xor"),
            "Choice defaults to its first option"
        );
    }

    #[test]
    fn apply_folds_resolved_values_into_options() {
        let dialog = KeyDialog::new(
            "siglus",
            &siglus_caps(),
            Retry::Job(Job::Open {
                input: PathBuf::from("/x.pck"),
            }),
        );
        let options = EngineOptions::new();
        // Text prompts are unresolved → not ready, and they stay out of
        // the options; the Choice prompt resolves to its default option
        // ("xor") and DOES apply.
        assert!(!dialog.is_ready());
        let applied = dialog.apply(options);
        assert_eq!(applied.get("VNFORGE_SIGLUS_STRING_CODEC"), Some("xor"));
        assert_eq!(applied.get("VNFORGE_SIGLUS_EXE_KEY"), None);
        assert_eq!(applied.get("VNFORGE_SIGLUS_SCENE_KEY"), None);
    }

    #[test]
    fn fallback_dialog_for_undeclared_variables() {
        let dialog = KeyDialog::with_fallback(
            "kirikiri",
            "VNFORGE_KIRIKIRI_CRYPT",
            "per-title scheme",
            Retry::Preview { index: 0 },
        );
        assert_eq!(dialog.prompts.len(), 1);
        assert_eq!(dialog.prompts[0].name, "VNFORGE_KIRIKIRI_CRYPT");
        assert!(!dialog.is_ready());
        let mut filled = dialog;
        filled.prompts[0].value = "hash".into();
        assert!(filled.is_ready());
        let applied = filled.apply(EngineOptions::new());
        assert_eq!(applied.get("VNFORGE_KIRIKIRI_CRYPT"), Some("hash"));
    }
}
