//! # vnforge-engines
//!
//! One module per engine, feature-gated so users can compile only what they
//! need (`--features kirikiri,renpy`). This mirrors the isolation VNTools-rs
//! achieves with one crate per engine (overflow-lpp, topcat-tcd3, ...),
//! while sharing the `vnforge-core` traits akaibu-style.
//!
//! Engine-specific crypto lives *only* here: the YPF name-scramble tables
//! are data inside the `yuris` module; if a future engine needs Blowfish or
//! RC4, that dependency will be an optional feature of *this* crate, never
//! of `vnforge-core` (the "golden rule" from the spec).

#![forbid(unsafe_code)]

#[cfg(feature = "artemis")]
pub mod artemis;
#[cfg(feature = "buriko")]
pub mod buriko;
#[cfg(feature = "catsystem")]
pub mod catsystem;
#[cfg(feature = "kirikiri")]
pub mod kirikiri;
#[cfg(feature = "kirikiri")]
#[path = "kirikiri_crypto.rs"]
mod kirikiri_crypto;
#[cfg(feature = "kirikiri")]
#[path = "kirikiri_cz.rs"]
mod kirikiri_cz;
#[cfg(feature = "kirikiri")]
#[path = "kirikiri_scheme_tables.rs"]
mod kirikiri_scheme_tables;
#[cfg(feature = "link6")]
pub mod link6;
#[cfg(feature = "majiro")]
pub mod majiro;
#[cfg(feature = "nscripter")]
pub mod nscripter;
#[cfg(feature = "nscripter")]
#[path = "nscripter_crypto.rs"]
mod nscripter_crypto;
#[cfg(feature = "qlie")]
pub mod qlie;
#[cfg(feature = "renpy")]
pub mod renpy;
#[cfg(feature = "yuris")]
pub mod yuris;

#[cfg(feature = "ai6win")]
pub mod ai6win;
#[cfg(feature = "ail")]
pub mod ail;
#[cfg(feature = "ain")]
pub mod ain;
#[cfg(feature = "alk")]
pub mod alk;
#[cfg(feature = "bgi")]
pub mod bgi;
#[cfg(feature = "csystem")]
pub mod csystem;
#[cfg(feature = "eagls")]
pub mod eagls;
#[cfg(feature = "edoire")]
pub mod edoire;
#[cfg(feature = "eushully")]
pub mod eushully;
#[cfg(feature = "keypak")]
pub mod keypak;
#[cfg(feature = "liar")]
pub mod liar;
#[cfg(feature = "livemaker")]
pub mod livemaker;
#[cfg(any(feature = "livemaker", feature = "lsb"))]
#[path = "livemaker_scramble.rs"]
pub(crate) mod livemaker_scramble;
#[cfg(feature = "lsb")]
pub mod lsb;
#[cfg(feature = "malie")]
pub mod malie;
#[cfg(feature = "reallive")]
pub mod reallive;
#[cfg(feature = "csystem")]
#[path = "shsystem.rs"]
pub(crate) mod shsystem;
#[cfg(feature = "siglus")]
pub mod siglus;
#[cfg(feature = "wildbug")]
pub mod wildbug;

use std::sync::Arc;

/// Registry with every feature-enabled adapter. This is what the CLI (and a
/// future GUI) consumes; adding an engine means adding a module + one line
/// here, with zero changes to `vnforge-core`.
pub fn default_registry() -> vnforge_core::Registry {
    let builder = vnforge_core::RegistryBuilder::new();
    #[allow(unused_mut)]
    let mut builder = builder;
    #[cfg(feature = "kirikiri")]
    {
        builder = builder.register(Arc::new(kirikiri::KirikiriAdapter));
    }
    #[cfg(feature = "renpy")]
    {
        builder = builder.register(Arc::new(renpy::RenpyAdapter));
    }
    #[cfg(feature = "yuris")]
    {
        builder = builder.register(Arc::new(yuris::YurisAdapter));
    }
    #[cfg(feature = "nscripter")]
    {
        builder = builder.register(Arc::new(nscripter::NscripterAdapter));
    }
    #[cfg(feature = "artemis")]
    {
        builder = builder.register(Arc::new(artemis::ArtemisAdapter));
    }
    #[cfg(feature = "majiro")]
    {
        builder = builder.register(Arc::new(majiro::MajiroAdapter));
    }
    #[cfg(feature = "buriko")]
    {
        builder = builder.register(Arc::new(buriko::BurikoAdapter));
    }
    #[cfg(feature = "link6")]
    {
        builder = builder.register(Arc::new(link6::Link6Adapter));
    }
    #[cfg(feature = "catsystem")]
    {
        builder = builder.register(Arc::new(catsystem::CatsystemAdapter));
    }
    #[cfg(feature = "qlie")]
    {
        builder = builder.register(Arc::new(qlie::QlieAdapter));
    }
    #[cfg(feature = "bgi")]
    {
        builder = builder.register(Arc::new(bgi::BgiAdapter));
    }
    #[cfg(feature = "eushully")]
    {
        builder = builder.register(Arc::new(eushully::EushullyAdapter));
    }
    #[cfg(feature = "malie")]
    {
        builder = builder.register(Arc::new(malie::MalieAdapter));
    }
    #[cfg(feature = "liar")]
    {
        builder = builder.register(Arc::new(liar::LiarAdapter));
    }
    #[cfg(feature = "ai6win")]
    {
        builder = builder.register(Arc::new(ai6win::Ai6WinAdapter));
    }
    #[cfg(feature = "alk")]
    {
        builder = builder.register(Arc::new(alk::AlkAdapter));
        #[cfg(feature = "edoire")]
        {
            builder = builder.register(Arc::new(edoire::EdoireAdapter));
        }
    }
    #[cfg(feature = "keypak")]
    {
        builder = builder.register(Arc::new(keypak::KeyPakAdapter));
    }
    #[cfg(feature = "livemaker")]
    {
        builder = builder.register(Arc::new(livemaker::LiveMakerAdapter));
    }
    #[cfg(feature = "reallive")]
    {
        builder = builder.register(Arc::new(reallive::RealliveAdapter));
    }
    #[cfg(feature = "siglus")]
    {
        builder = builder.register(Arc::new(siglus::SiglusAdapter));
    }
    #[cfg(feature = "ain")]
    {
        builder = builder.register(Arc::new(ain::AinAdapter));
    }
    #[cfg(feature = "lsb")]
    {
        builder = builder.register(Arc::new(lsb::LsbAdapter));
    }
    // The remaining tier2 adapters. These were implemented with module
    // tests + fixtures but never wired into the registry (a tier2 commit
    // oversight) — registered now; `cargo test --workspace` confirms no
    // detection regressions (see the tests below).
    #[cfg(feature = "csystem")]
    {
        builder = builder.register(Arc::new(csystem::CsystemAdapter));
    }
    #[cfg(feature = "eagls")]
    {
        builder = builder.register(Arc::new(eagls::EaglsAdapter));
    }
    #[cfg(feature = "ail")]
    {
        builder = builder.register(Arc::new(ail::AilAdapter));
    }
    #[cfg(feature = "wildbug")]
    {
        builder = builder.register(Arc::new(wildbug::WildbugAdapter));
    }
    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every feature-enabled adapter must end up in the registry: the
    /// tier2 csystem/eagls/ail/wildbug modules once shipped unregistered
    /// by mistake, which silently made `vnforge detect` useless for them.
    #[test]
    fn default_registry_registers_every_adapter() {
        let reg = default_registry();
        let ids = reg.engine_ids();
        // 23 historical + csystem, eagls, ail, wildbug (tier2 additions).
        assert_eq!(ids.len(), 27, "registry contents: {ids:?}");
        for id in ["csystem", "eagls", "ail", "wildbug"] {
            assert!(ids.contains(&id), "missing {id}: {ids:?}");
        }
    }

    /// No detection regressions from the newly registered adapters: each
    /// one still claims its own fixture unambiguously through the full
    /// registry probe cascade.
    #[test]
    fn newly_registered_adapters_detect_their_fixtures() {
        let reg = default_registry();
        let fixture = |name: &str| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures")
                .join(name)
        };
        let cases = [
            ("Arc01.dat", "csystem"),
            ("game.idx", "eagls"),
            ("ail.dat", "ail"),
            ("wildbug.wbp", "wildbug"),
        ];
        for (file, engine) in cases {
            let det = reg
                .detect(&fixture(file))
                .unwrap_or_else(|e| panic!("detect({file}): {e}"));
            assert_eq!(det.engine, engine, "{file}: {det:?}");
        }
    }
}
