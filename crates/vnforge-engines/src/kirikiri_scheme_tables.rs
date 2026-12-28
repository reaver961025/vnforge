//! Embedded per-title XP3 crypt parameters, extracted from GARbro
//! `ArcFormats/Resources/Formats.dat` (v148) with a NRBF parser.
//! These cover the parameterized ICrypt schemes whose key material
//! GARbro ships in its scheme database; users select the scheme by
//! title or by explicit parameters via `VNFORGE_KIRIKIRI_CRYPT`.

/// (title, mask, key_seq) for SmxCrypt.
pub(crate) static SMX_TABLES: &[(&str, u32, &[u8])] = &[
    ("Bura Bura", 3, &[3, 5, 4, 3, 8]),
    ("Hataraku Otona no Ren'ai Jijou", 2, &[3, 1, 0, 2]),
    ("Izuna Zanshinken", 5, &[3, 8, 7, 6, 5, 4, 2]),
    ("Sekisaba!", 5, &[2, 5, 4, 3, 2, 2, 3]),
    ("Yaya, Okiba ga Nai!", 4, &[1, 3, 3, 2, 4, 1]),
    ("Yurikago yori Tenshi made", 4, &[2, 3, 4, 5, 4, 2]),
];

/// (title, seed) for AkabeiCrypt (MadoCrypt inherits with its own seeds).
pub(crate) static AKABEI_SEEDS: &[(&str, u32)] = &[
    ("Aa Mama ni Naru!", 3598228156),
    ("AI Love", 734916043),
    ("Bosei Kanojo -Shikyuu Kikan Hen-", 3598228156),
    ("Bukkake! Doshikoring MINUKI Max Acme...", 3854429322),
    ("CharaBration!", 3854429322),
    ("Haru to Yuki", 3854429322),
    ("Inochi no Spare", 771534797),
    ("Inochi no Spare [Trial]", 716950749),
    ("Kamaitachi no Yoru", 3854429322),
    ("Onee-chan no Yuuwaku", 705275717),
    ("Ryuukishi Bloody†Saga", 3854429322),
    ("Shoujo to Toshi no Sa, Futamawari.", 3854429322),
    ("Teakamamire no Tenshi", 3737124058),
    ("Teakamamire no Danshi", 3854429322),
    ("Teakamamire no Fukushuu", 3598228156),
];
pub(crate) static MADO_SEEDS: &[(&str, u32)] = &[
    ("Hentai Keimusho 24-ji", 0),
    ("Kari Gurashi Ren'ai", 0),
    ("Namaiki Delation", 0),
    ("Oni no Wakusei", 0),
    ("Puramai Wars", 0),
    ("Treasure Hunting", 0),
    ("Yakimochi Stream", 4076513695),
];

/// (title, key_xor, first_xor, zero_xor) for SmileCrypt.
pub(crate) static SMILE_PARAMS: &[(&str, u32, u8, u8)] = &[
    ("Boku to Koi Suru Ponkotsu Akuma.", 3505437307, 123, 94),
    (
        "Boku to Koi Suru Ponkotsu Akuma. Suggoi Ecchi!",
        3505437307,
        123,
        94,
    ),
    ("Imouto no Seiiki", 552518022, 134, 60),
    ("Neko Para Extra", 1146260359, 135, 35),
    ("Royal Garden", 1651056185, 57, 106),
];

/// (title, byte key) for StripeCrypt.
pub(crate) static STRIPE_KEYS: &[(&str, u8)] = &[("Specialite!", 175)];

/// (title, byte key) for XorCrypt.
pub(crate) static XOR_KEYS: &[(&str, u8)] = &[
    ("Boku no Mirai wa, Koi to Kakin to", 227),
    ("Boku no Mirai wa, Koi to Kakin to [Trial]", 49),
    ("Deatte 5-fun wa Ore no Mono!", 53),
    ("Kamidanomi Shisugite Ore no Mirai ga Yabai.", 205),
    ("Yurameku Kokoro ni Michita Sekai de", 205),
    ("Yuusha to Maou to, Majo no Cafe", 205),
];

/// PURELY x CATION PuCa override tables (hash → key byte).
pub(crate) static PUCA_HASH_TABLE: &[u32] = &[
    2973060117, 3110907910, 5928495, 3996087360, 59226653, 3654524669, 4285421800, 3106491131,
    3503769144, 2695546800, 3466626651, 476175124, 4011134407, 1134990289, 1896688000, 3350866490,
    4256029198, 1234119340, 4286929704, 2375390458, 1511181946, 1873108191, 713711560, 3871855233,
    1166290799, 1983402936, 59142054, 1436954750, 3775493970, 2381873347, 1652264962, 1773190413,
    1901946443, 2983697227, 3386732454, 1420405981, 3458099917, 3459696020, 2854601074, 2151150242,
    873580943, 3951633673, 858980605, 3394701319, 3477634643, 1155964947, 2121337663, 1750793461,
    3317152749, 1508931760, 106697855, 1530528080, 3681333500, 4250263468, 2727502642, 3032903351,
    443565257, 2317297865, 1552064824, 1746688873, 3147812161,
];
pub(crate) static PUCA_KEY_TABLE: &[u8] = &[
    148, 249, 208, 191, 226, 2, 23, 4, 199, 79, 164, 235, 56, 46, 127, 197, 241, 83, 215, 5, 133,
    32, 55, 126, 144, 71, 89, 129, 173, 60, 253, 242, 180, 180, 89, 34, 50, 107, 141, 93, 112, 246,
    2, 248, 172, 236, 192, 10, 18, 79, 128, 175, 3, 83, 205, 72, 54, 54, 199, 150, 190,
];
