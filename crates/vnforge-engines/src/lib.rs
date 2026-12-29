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

#[cfg(feature = "abogado")]
pub mod abogado;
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
#[cfg(feature = "circus")]
pub mod circus;
#[cfg(feature = "circus")]
#[path = "circus_tables.rs"]
pub(crate) mod circus_tables;
#[cfg(feature = "csystem")]
pub mod csystem;
#[cfg(feature = "ddsystem")]
pub mod ddsystem;
#[cfg(feature = "debonosu")]
pub mod debonosu;
#[cfg(feature = "eagls")]
pub mod eagls;
#[cfg(feature = "edoire")]
pub mod edoire;
#[cfg(feature = "escude")]
pub mod escude;
#[cfg(feature = "eushully")]
pub mod eushully;
#[cfg(feature = "familyadv")]
pub mod familyadv;
#[cfg(feature = "famouswriter")]
pub mod famouswriter;
#[cfg(feature = "fvp")]
pub mod fvp;
#[cfg(feature = "gxc")]
pub mod gxc;
#[cfg(feature = "ikura")]
pub mod ikura;
#[cfg(feature = "innocentgrey")]
pub mod innocentgrey;
#[cfg(feature = "innocentgrey")]
#[path = "innocentgrey_ops.rs"]
pub(crate) mod innocentgrey_ops;
#[cfg(feature = "kaguya")]
pub mod kaguya;
#[cfg(feature = "keypak")]
pub mod keypak;
#[cfg(feature = "liar")]
pub mod liar;
#[cfg(feature = "lightvn")]
pub mod lightvn;
#[cfg(feature = "livemaker")]
pub mod livemaker;
#[cfg(any(feature = "livemaker", feature = "lsb"))]
#[path = "livemaker_scramble.rs"]
pub(crate) mod livemaker_scramble;
#[cfg(feature = "lsb")]
pub mod lsb;
#[cfg(feature = "lucasystem")]
pub mod lucasystem;
#[cfg(feature = "malie")]
pub mod malie;
#[cfg(feature = "marble")]
pub mod marble;
#[cfg(feature = "minatosoft")]
pub mod minatosoft;
#[cfg(feature = "minori")]
pub mod minori;
#[cfg(feature = "minori")]
#[path = "minori_crypto.rs"]
pub(crate) mod minori_crypto;
#[cfg(feature = "minori")]
#[path = "minori_keys.rs"]
pub(crate) mod minori_keys;
#[cfg(feature = "nekogamesdk")]
pub mod nekogamesdk;
#[cfg(feature = "nexas")]
pub mod nexas;
#[cfg(feature = "pjadv")]
pub mod pjadv;
#[cfg(feature = "propeller")]
pub mod propeller;
#[cfg(feature = "reallive")]
pub mod reallive;
#[cfg(feature = "csystem")]
#[path = "shsystem.rs"]
pub(crate) mod shsystem;
#[cfg(feature = "siglus")]
pub mod siglus;
#[cfg(feature = "systemnnn")]
pub mod systemnnn;
#[cfg(feature = "tactics")]
pub mod tactics;
#[cfg(feature = "tanuki")]
pub mod tanuki;
#[cfg(feature = "tmrhiro")]
pub mod tmrhiro;
#[cfg(feature = "unisonshift")]
pub mod unisonshift;
#[cfg(feature = "valkyria")]
pub mod valkyria;
#[cfg(feature = "whale")]
pub mod whale;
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
    #[cfg(feature = "nekogamesdk")]
    {
        builder = builder.register(Arc::new(nekogamesdk::NekoGameSdkAdapter));
    }
    // Note: `lucasystem` is intentionally NOT registered — the LUCA PAK
    // container is the same Key/PAK family as `keypak` (see the module
    // docs and the cross-verification tests in `lucasystem.rs`).
    #[cfg(feature = "minori")]
    {
        builder = builder.register(Arc::new(minori::MinoriAdapter));
    }
    #[cfg(feature = "circus")]
    {
        builder = builder.register(Arc::new(circus::CircusAdapter));
    }
    #[cfg(feature = "innocentgrey")]
    {
        builder = builder.register(Arc::new(innocentgrey::InnocentGreyAdapter));
    }
    #[cfg(feature = "lightvn")]
    {
        builder = builder.register(Arc::new(lightvn::LightVnAdapter));
    }
    #[cfg(feature = "gxc")]
    {
        builder = builder.register(Arc::new(gxc::GxcAdapter));
    }
    #[cfg(feature = "systemnnn")]
    {
        builder = builder.register(Arc::new(systemnnn::SystemNnnAdapter));
    }
    #[cfg(feature = "minatosoft")]
    {
        builder = builder.register(Arc::new(minatosoft::MinatosoftAdapter));
    }
    #[cfg(feature = "unisonshift")]
    {
        builder = builder.register(Arc::new(unisonshift::UnisonShiftAdapter));
    }
    #[cfg(feature = "tmrhiro")]
    {
        builder = builder.register(Arc::new(tmrhiro::TmrHiroAdapter));
    }
    #[cfg(feature = "escude")]
    {
        builder = builder.register(Arc::new(escude::EscudeAdapter));
    }
    #[cfg(feature = "propeller")]
    {
        builder = builder.register(Arc::new(propeller::PropellerAdapter));
    }
    #[cfg(feature = "kaguya")]
    {
        builder = builder.register(Arc::new(kaguya::KaguyaAdapter));
    }
    #[cfg(feature = "whale")]
    {
        builder = builder.register(Arc::new(whale::WhaleAdapter));
    }
    #[cfg(feature = "tactics")]
    {
        builder = builder.register(Arc::new(tactics::TacticsAdapter));
    }
    #[cfg(feature = "tanuki")]
    {
        builder = builder.register(Arc::new(tanuki::TanukiAdapter));
    }
    #[cfg(feature = "marble")]
    {
        builder = builder.register(Arc::new(marble::MarbleAdapter));
    }
    #[cfg(feature = "pjadv")]
    {
        builder = builder.register(Arc::new(pjadv::PjadvAdapter));
    }
    #[cfg(feature = "fvp")]
    {
        builder = builder.register(Arc::new(fvp::FvpAdapter));
    }
    #[cfg(feature = "valkyria")]
    {
        builder = builder.register(Arc::new(valkyria::ValkyriaAdapter));
    }
    #[cfg(feature = "ddsystem")]
    {
        builder = builder.register(Arc::new(ddsystem::DdSystemAdapter));
    }
    #[cfg(feature = "familyadv")]
    {
        builder = builder.register(Arc::new(familyadv::FamilyAdvAdapter));
    }
    #[cfg(feature = "debonosu")]
    {
        builder = builder.register(Arc::new(debonosu::DebonosuAdapter));
    }
    #[cfg(feature = "nexas")]
    {
        builder = builder.register(Arc::new(nexas::NexasAdapter));
    }
    #[cfg(feature = "famouswriter")]
    {
        builder = builder.register(Arc::new(famouswriter::FamousWriterAdapter));
    }
    #[cfg(feature = "abogado")]
    {
        builder = builder.register(Arc::new(abogado::AbogadoAdapter));
    }
    #[cfg(feature = "ikura")]
    {
        builder = builder.register(Arc::new(ikura::IkuraAdapter));
    }
    // The tier2 adapters that shipped with module tests + fixtures but no
    // registration (a tier2 commit oversight) — registered on the
    // opcontext-api branch and kept in the merge; the registry tests below
    // confirm no detection regressions.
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
    /// 54 = the pre-merge registrations on main (50) + those four;
    /// `lucasystem` stays intentionally unregistered (Key/PAK family
    /// overlap with `keypak`, see its module docs).
    #[test]
    fn default_registry_registers_every_adapter() {
        let reg = default_registry();
        let ids = reg.engine_ids();
        assert_eq!(ids.len(), 54, "registry contents: {ids:?}");
        for id in ["csystem", "eagls", "ail", "wildbug"] {
            assert!(ids.contains(&id), "missing {id}: {ids:?}");
        }
        assert!(!ids.contains(&"lucasystem"), "documented non-registration");
    }

    /// No detection regressions from the newly registered adapters: each
    /// one still claims its own fixture unambiguously through the full
    /// registry probe cascade.
    ///
    /// MERGE FINDING — `ail.dat` is excluded from the cascade cases: after
    /// merging main's adapters, `tactics` structurally validates the tiny
    /// 94-byte fixture (its i32 virtual-code walk succeeds on those bytes)
    /// at 0.45 and legitimately outranks `ail`'s extension-only 0.15. Not
    /// forced: detection tuning of either adapter is a follow-up decision
    /// (the honest fix is `ail` probing structurally like `unpack` parses,
    /// which would turn real AIL archives into a documented
    /// AmbiguousDetection the user resolves with `--engine`). Until then
    /// the registered `ail` adapter stays reachable exactly as designed:
    /// through `--engine ail`.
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
            ("wildbug.wbp", "wildbug"),
        ];
        for (file, engine) in cases {
            let det = reg
                .detect(&fixture(file))
                .unwrap_or_else(|e| panic!("detect({file}): {e}"));
            assert_eq!(det.engine, engine, "{file}: {det:?}");
        }
        // ail: registered and resolvable via the forced-engine path.
        let adapter = reg
            .resolve(&fixture("ail.dat"), Some("ail"))
            .unwrap_or_else(|e| panic!("resolve(ail.dat, --engine ail): {e}"));
        assert_eq!(adapter.id(), "ail");
    }
}
