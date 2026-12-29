//! Published InnocentGrey `.s` script opcode table.
//!
//! Factual layout data extracted from shimamura-sakura/FlowerScript
//! `iglib/flowerscript.py` (`OPS`, 69 opcodes): per-opcode fixed-field
//! layout for the `opcode u8 | opsize u8 | fields…` framing — string
//! bytes follow the last fixed field, `opsize = 2 + fixed sizes`. The
//! upstream table covers the FLOWERS-era scripts (ete/hiver); opcodes
//! outside it are a typed parse error rather than a guess.
//!
//! Field kinds: Int (little-endian number), Label (u32 absolute
//! op-offset target), StrLen (string byte length), Raw (opaque bytes).

#![allow(clippy::all)] // generated data module

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Int,
    Label,
    StrLen,
    Raw,
}

#[derive(Debug)]
pub struct OpDef {
    pub opcode: u8,
    pub name: &'static str,
    pub fields: &'static [(usize, FieldKind)],
}

impl OpDef {
    /// `opsize` byte value: 2 + fixed field sizes (string bytes are NOT
    /// counted — FlowerScript `Op.opsize`/`Op.r`).
    pub fn opsize(&self) -> usize {
        2 + self.fields.iter().map(|f| f.0).sum::<usize>()
    }
}

pub static OPS: &[OpDef] = &[
    OpDef {
        opcode: 0x00,
        name: "dlg_str",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0x01,
        name: "exit",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x02,
        name: "jmp_script",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0x04,
        name: "val_set",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x05,
        name: "val_add",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x06,
        name: "jmp_eq",
        fields: &[
            (2, FieldKind::Raw),
            (2, FieldKind::Int),
            (2, FieldKind::Raw),
            (4, FieldKind::Int),
            (4, FieldKind::Label),
        ],
    },
    OpDef {
        opcode: 0x08,
        name: "jmp_be",
        fields: &[
            (2, FieldKind::Raw),
            (2, FieldKind::Int),
            (2, FieldKind::Raw),
            (4, FieldKind::Int),
            (4, FieldKind::Label),
        ],
    },
    OpDef {
        opcode: 0x09,
        name: "jmp_le",
        fields: &[
            (2, FieldKind::Raw),
            (2, FieldKind::Int),
            (2, FieldKind::Raw),
            (4, FieldKind::Int),
            (4, FieldKind::Label),
        ],
    },
    OpDef {
        opcode: 0x0C,
        name: "dlg_num",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x0D,
        name: "jmp",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Label)],
    },
    OpDef {
        opcode: 0x0E,
        name: "wait",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x0F,
        name: "bg_0f",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0x10,
        name: "bg_10",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0x11,
        name: "fg_clear",
        fields: &[(6, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x12,
        name: "fg_12",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0x13,
        name: "fg_metrics",
        fields: &[
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
        ],
    },
    OpDef {
        opcode: 0x14,
        name: "crossfade",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x16,
        name: "bg_color",
        fields: &[
            (2, FieldKind::Int),
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (1, FieldKind::Int),
        ],
    },
    OpDef {
        opcode: 0x1B,
        name: "sel_end",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x1C,
        name: "sel_beg",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x1D,
        name: "sel_add",
        fields: &[(2, FieldKind::StrLen), (4, FieldKind::Label)],
    },
    OpDef {
        opcode: 0x1E,
        name: "0x1e",
        fields: &[(1, FieldKind::Int), (1, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x21,
        name: "mark_end",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x22,
        name: "bgm_play",
        fields: &[
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (3, FieldKind::Raw),
            (1, FieldKind::StrLen),
        ],
    },
    OpDef {
        opcode: 0x23,
        name: "bgm_stop",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x24,
        name: "bgm_fadeout",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x25,
        name: "bgm_fadein",
        fields: &[
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (4, FieldKind::Int),
            (1, FieldKind::StrLen),
            (3, FieldKind::Raw),
        ],
    },
    OpDef {
        opcode: 0x27,
        name: "v_play",
        fields: &[(5, FieldKind::Raw), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0x28,
        name: "se_play",
        fields: &[
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (3, FieldKind::Raw),
            (1, FieldKind::StrLen),
        ],
    },
    OpDef {
        opcode: 0x29,
        name: "se_stop",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x2A,
        name: "v_stop",
        fields: &[],
    },
    OpDef {
        opcode: 0x2C,
        name: "se_fadeout",
        fields: &[],
    },
    OpDef {
        opcode: 0x2D,
        name: "se_fadein",
        fields: &[
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (4, FieldKind::Int),
            (1, FieldKind::StrLen),
            (3, FieldKind::Raw),
        ],
    },
    OpDef {
        opcode: 0x35,
        name: "yuri",
        fields: &[(1, FieldKind::Int), (1, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x36,
        name: "0x36",
        fields: &[],
    },
    OpDef {
        opcode: 0x3A,
        name: "0x3a",
        fields: &[],
    },
    OpDef {
        opcode: 0x3B,
        name: "jmp_nishuume",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Label)],
    },
    OpDef {
        opcode: 0x3F,
        name: "add_backlog",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0x40,
        name: "dlg_mode",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x4C,
        name: "dlg_clear",
        fields: &[],
    },
    OpDef {
        opcode: 0x4D,
        name: "dlg_fade",
        fields: &[],
    },
    OpDef {
        opcode: 0x50,
        name: "scr_eff",
        fields: &[],
    },
    OpDef {
        opcode: 0x51,
        name: "scr_eff_stop",
        fields: &[],
    },
    OpDef {
        opcode: 0x54,
        name: "wait_click",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x57,
        name: "0x57",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x5D,
        name: "0x5d",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x5E,
        name: "0x5e",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x5F,
        name: "0x5f",
        fields: &[(2, FieldKind::Int), (4, FieldKind::Label)],
    },
    OpDef {
        opcode: 0x60,
        name: "WHAT_THE_FUCK_0x60",
        fields: &[(82, FieldKind::Raw)],
    },
    OpDef {
        opcode: 0x61,
        name: "0x61",
        fields: &[(1, FieldKind::Int), (1, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x72,
        name: "fg_anim_a",
        fields: &[
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Raw),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
        ],
    },
    OpDef {
        opcode: 0x73,
        name: "fg_anim_b",
        fields: &[
            (1, FieldKind::Int),
            (1, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
            (2, FieldKind::Raw),
            (2, FieldKind::Int),
            (2, FieldKind::Int),
        ],
    },
    OpDef {
        opcode: 0x74,
        name: "fg_anim_start",
        fields: &[],
    },
    OpDef {
        opcode: 0x75,
        name: "fg_anim_stop",
        fields: &[],
    },
    OpDef {
        opcode: 0x83,
        name: "0x83",
        fields: &[(2, FieldKind::Raw), (4, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x8B,
        name: "0x8b",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0x9C,
        name: "fg_9c",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0xB2,
        name: "play_video",
        fields: &[],
    },
    OpDef {
        opcode: 0xB3,
        name: "0xb3",
        fields: &[],
    },
    OpDef {
        opcode: 0xB4,
        name: "fg_avatar",
        fields: &[(1, FieldKind::Int), (1, FieldKind::StrLen)],
    },
    OpDef {
        opcode: 0xB6,
        name: "dlg_mode",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0xB8,
        name: "nop_chapter",
        fields: &[(1, FieldKind::Int), (1, FieldKind::Int)],
    },
    OpDef {
        opcode: 0xBA,
        name: "0xba",
        fields: &[(2, FieldKind::Int)],
    },
    OpDef {
        opcode: 0xBB,
        name: "bgm_vol_bb",
        fields: &[],
    },
    OpDef {
        opcode: 0xBC,
        name: "bgm_vol_bc",
        fields: &[],
    },
    OpDef {
        opcode: 0xBD,
        name: "glb_volume_bd",
        fields: &[],
    },
    OpDef {
        opcode: 0xBE,
        name: "glb_volume_be",
        fields: &[],
    },
    OpDef {
        opcode: 0xBF,
        name: "0xbf",
        fields: &[],
    },
    OpDef {
        opcode: 0xC0,
        name: "0xc0",
        fields: &[],
    },
];
