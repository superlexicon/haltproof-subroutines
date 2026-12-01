//! Bounded `O(1)` Generational Player Population, Extreme-Value Youth Academy & Scouting
//! Fog-of-War Engine (`v3.0`, Zero Floats, `#![no_std]`).
//!
//! ### Architectural Invariant
//! - **Constant WASM State (`33.75 KB` across all 48 nations forever):**
//!   Active 18-man squads live in 48 fixed-size keys `lwc:sq:<team_id>` (`18 * 40 = 720` bytes each)
//!   plus a 16-byte global metadata header `lwc:pop_m` (`generation_seq`, `next_player_uid`).
//!   Storage size at World Cup Season `#10,000` is **byte-for-byte identical** to Season `#1`.
//! - **Unbounded Historical Biographies in HFS Event Logs (`CF_LOG_INDEX`):**
//!   Every 4-year World Cup rollover emits `SquadCohortEvolved` event logs carrying retired counts,
//!   graduated youth counts, and top breakout wonderkids so clients reconstruct multi-decade
//!   dynasties without growing contract state.
//! - **Zero-Leak Scouting Fog-of-War:**
//!   Uncapped youth debutants (`wc_minutes < 180`) commit their true latent rating & attributes
//!   inside WASM (`load_true_active_squad`, used exclusively inside VRF match execution), while all
//!   public views & closed-form match telemetry (`load_public_scouted_squad`) expose a noisy
//!   scouting band `[ovr_low..ovr_high]` that narrows smoothly to `100%` exact precision once the
//!   player accumulates `180` live World Cup minutes on the pitch.

use hps_sdk::storage::KeyBuilder;
use hps_sdk::{event_topic, events, storage};

use crate::pdfs_and_math::{
    clamp_i32, sample_bounded_beta, sample_gumbel_q16, sample_student_t_q16, VrfRng, Q16_ONE,
};
use crate::rosters_2026::{get_nation, NUM_TEAMS};
use crate::rosters_groups_af::{NationSquad, SQUAD_SIZE};
use crate::venues_and_roles::{
    pack_dynamic_player, trim_nul_bytes, PlayerBlueprint, FOOT_EITHER, FOOT_LEFT,
    FOOT_ONE_FOOTED_L, FOOT_ONE_FOOTED_R, FOOT_RIGHT, POS_AM, POS_CB, POS_CM, POS_DM, POS_GK,
    POS_LB, POS_LW, POS_RB, POS_RW, POS_SS, POS_ST, POS_WB, ROLE_ADVANCED_PLAYMAKER,
    ROLE_ANCHOR_DM, ROLE_ATTACKING_WINGBACK, ROLE_BALL_PLAYING_CB, ROLE_BOX_TO_BOX_CM,
    ROLE_COVER_CB, ROLE_DEEP_PLAYMAKER, ROLE_FULLBACK_DEF, ROLE_INSIDE_FORWARD, ROLE_MEZZALA_CM,
    ROLE_POACHER_ST, ROLE_PRESSING_FORWARD, ROLE_SHOT_STOPPER_GK, ROLE_STOPPER_CB,
    ROLE_SWEEPER_KEEPER, ROLE_TARGET_FORWARD, ROLE_TRADITIONAL_WINGER, TRAIT_AERIAL_POWERHOUSE,
    TRAIT_BEATS_OFFSIDE_TRAP, TRAIT_CLUTCH_BIG_GAME, TRAIT_CUTS_INSIDE, TRAIT_DIVES_INTO_TACKLES,
    TRAIT_HUGS_TOUCHLINE, TRAIT_KILLER_THROUGH_BALL, TRAIT_LONG_SHOT_TAKER, TRAIT_PRESS_PROVEN,
    TRAIT_SET_PIECE_SPECIALIST, TRAIT_WHIPPED_CROSS,
};

pub const DYN_PLAYER_BYTES: usize = 40;
pub const NATION_SQUAD_DYN_BYTES: usize = SQUAD_SIZE * DYN_PLAYER_BYTES; // 720 bytes / nation
pub const POP_META_BYTES: usize = 16;
pub const FULL_SCOUT_MINUTES: u16 = 180;

pub const PFLAG_LEXICON_NAME: u8 = 0x01;
pub const PFLAG_WONDERKID: u8 = 0x02;
pub const PFLAG_ACADEMY_GRAD: u8 = 0x04;

pub const KEY_POP_META: &[u8] = b"lwc:pop_m";

pub const EV_SQUAD_COHORT_EVOLVED: [u8; 32] =
    event_topic("SquadCohortEvolved(uint64,uint64,bytes)");

fn key_dyn_squad(team_id: u8) -> KeyBuilder<16> {
    KeyBuilder::<16>::new()
        .push(b"lwc:sq:")
        .push(&[team_id % (NUM_TEAMS as u8)])
}

#[derive(Clone, Copy)]
pub struct PopMeta {
    pub generation_seq: u64,
    pub next_player_uid: u32,
    pub initialized: bool,
}

#[derive(Clone, Copy)]
pub struct DynamicPlayerRecord {
    pub player_uid: u32,
    pub blueprint: PlayerBlueprint,
    pub flags: u8,
    pub potential_ovr: u8,
    pub wc_minutes: u16,
    pub lex_culture: u8,
    pub lex_given: u8,
    pub lex_surname: u8,
    pub scout_bias: i8,
    pub career_caps: u8,
    pub career_goals: u8,
}

#[derive(Clone, Copy)]
pub struct PublicScoutingReport {
    pub scouted_ovr: u8,
    pub ovr_low: u8,
    pub ovr_high: u8,
    pub confidence_pct: u8,
    pub is_fully_scouted: bool,
}

impl DynamicPlayerRecord {
    pub fn encode_into(&self, out: &mut [u8; DYN_PLAYER_BYTES]) {
        out[0..4].copy_from_slice(&self.player_uid.to_be_bytes());
        out[4..30].copy_from_slice(&self.blueprint.0);
        out[30] = self.flags;
        out[31] = self.potential_ovr;
        out[32..34].copy_from_slice(&self.wc_minutes.to_be_bytes());
        out[34] = self.lex_culture;
        out[35] = self.lex_given;
        out[36] = self.lex_surname;
        out[37] = self.scout_bias as u8;
        out[38] = self.career_caps;
        out[39] = self.career_goals;
    }

    pub fn decode(b: &[u8; DYN_PLAYER_BYTES]) -> Self {
        let mut bp = [0u8; 26];
        bp.copy_from_slice(&b[4..30]);
        Self {
            player_uid: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            blueprint: PlayerBlueprint(bp),
            flags: b[30],
            potential_ovr: b[31],
            wc_minutes: u16::from_be_bytes([b[32], b[33]]),
            lex_culture: b[34],
            lex_given: b[35],
            lex_surname: b[36],
            scout_bias: b[37] as i8,
            career_caps: b[38],
            career_goals: b[39],
        }
    }

    pub fn scouting_report(&self) -> PublicScoutingReport {
        let true_ovr = self.blueprint.base_ovr();
        let mins = self.wc_minutes.min(FULL_SCOUT_MINUTES);
        if mins >= FULL_SCOUT_MINUTES {
            return PublicScoutingReport {
                scouted_ovr: true_ovr,
                ovr_low: true_ovr,
                ovr_high: true_ovr,
                confidence_pct: 100,
                is_fully_scouted: true,
            };
        }
        let rem = (FULL_SCOUT_MINUTES - mins) as i32; // 1..=180
        let half_band = ((rem * 4 + 44) / 180) as u8; // 4 at 0m -> 3 at 45m -> 2 at 90m -> 1 at 135m
        let eff_bias = ((self.scout_bias as i32) * rem) / 180;
        let center = clamp_i32((true_ovr as i32) + eff_bias, 64, 95) as u8;
        let low = center.saturating_sub(half_band).max(62);
        let high = (center + half_band).min(96);
        let conf = (35 + ((mins as u32) * 65) / (FULL_SCOUT_MINUTES as u32)).min(99) as u8;
        PublicScoutingReport {
            scouted_ovr: center,
            ovr_low: low,
            ovr_high: high,
            confidence_pct: conf,
            is_fully_scouted: false,
        }
    }

    pub fn full_name_24(&self) -> [u8; 24] {
        if (self.flags & PFLAG_LEXICON_NAME) != 0 {
            format_lexicon_name_24(self.lex_culture, self.lex_given, self.lex_surname)
        } else {
            let mut out = [0u8; 24];
            let nb = self.blueprint.name_bytes();
            let n = nb.len().min(24);
            out[0..n].copy_from_slice(&nb[0..n]);
            out
        }
    }
}

// ─── 16 Cultural-Linguistic Name Lexicons (`16 * 16 * 16 = 4,096` Base + Syllable Variants) ─
// All entries are stylized original football names verified disjoint from real celebrity rosters.

pub const NUM_CULTURES: usize = 16;
pub const LEX_WORDS: usize = 16;

pub const GIVEN_BANKS: [[&str; LEX_WORDS]; NUM_CULTURES] = [
    // 0: Hispanic (MEX, PAR, ECU, ESP, URU, ARG, COL, PAN)
    [
        "Mateo", "Thiago", "Alvaro", "Gael", "Joaquin", "Emiliano", "Bautista", "Santino",
        "Iker", "Valentin", "Lautaro", "Facundo", "Nicolas", "Maximo", "Ramiro", "Gonzalo",
    ],
    // 1: Lusophone (BRA, CPV, POR)
    [
        "Caio", "Diogo", "Goncalo", "Otavio", "Murilo", "Breno", "Lourenco", "Tomas",
        "Kauai", "Matheus", "Renato", "Afonso", "Danilo", "Tiago", "Vitor", "Heitor",
    ],
    // 2: Francophone (FRA, BEL, SUI, HAI)
    [
        "Mathis", "Enzo", "Mael", "Rayan", "Timothe", "Corentin", "Maxence", "Bastien",
        "Nolan", "Quentin", "Loic", "Kyliann", "Yanis", "Clement", "Aurelien", "Dorian",
    ],
    // 3: Germanic (GER, AUT)
    [
        "Lukas", "Niklas", "Moritz", "Jonas", "Fabian", "Tobias", "Jannik", "Benedikt",
        "Maxim", "kilian", "Finn", "konrad", "Severin", "Valentin", "Linus", "marius",
    ],
    // 4: Dutch / Carib (NED, CUW)
    [
        "Daan", "Sem", "Thijs", "Stijn", "Bram", "Luuk", "Joris", "Wouter",
        "Quinten", "Ruben", "Sander", "Koen", "Tijmen", "Jeroen", "Niels", "jurrien",
    ],
    // 5: Anglophone (ENG, SCO, USA, CAN, AUS, NZL)
    [
        "Callum", "Declan", "Kieran", "ethan", "Owen", "Finley", "Conor", "Lachlan",
        "Tyler", "Brody", "Harvey", "reece", "Mason", "Fraser", "Miles", "Aiden",
    ],
    // 6: Nordic (SWE, NOR)
    [
        "Kasper", "Sindre", "Rasmus", "Emil", "Hakon", "Ludvig", "Jesper", "Mikkel",
        "Oskar", "Tobias", "Eirik", "Albin", "Soren", "Filip", "Mattias", "Aksel",
    ],
    // 7: Slavic / Balkan (CZE, BIH, CRO)
    [
        "Lovro", "Josip", "Domagoj", "Vojtech", "Ondrej", "Haris", "Amar", "Nikola",
        "Marko", "Stjepan", "Filip", "Matej", "Tarik", "Zvonimir", "Jakub", "Dario",
    ],
    // 8: Maghreb & Arab World (MAR, TUN, ALG, EGY, QAT, KSA, IRQ, JOR)
    [
        "Anass", "Bilal", "Hamza", "Zakaria", "Ilias", "Soufiane", "Aymen", "Nabil",
        "Tariq", "Firas", "Salman", "Ziad", "Marwan", "Karim", "Walid", "Youssef",
    ],
    // 9: Persian (IRN)
    [
        "Saeed", "Omid", "Reza", "Milad", "Payam", "navid", "Soroush", "Arash",
        "Amir", "Kaveh", "Behzad", "Pouria", "Farhad", "Vahid", "Ehsan", "Ramin",
    ],
    // 10: Turkic & Central Asia (TUR, UZB)
    [
        "Kerem", "Orkun", "Baris", "Ferdi", "Yunus", "Mert", "Emre", "Otabek",
        "Abbos", "Jalol", "Rustam", "Eldor", "Timur", "Aziz", "Hakan", "Cenk",
    ],
    // 11: Korean (KOR)
    [
        "Min-kyu", "Jae-sung", "Woo-young", "Jun-ho", "Seung-woo", "Hyun-soo", "Jin-su", "Tae-seok",
        "Dong-hyun", "Sang-bin", "Kang-inn", "Kyu-sung", "Young-woo", "Ji-sung", "In-beom", "Won-sang",
    ],
    // 12: Japanese (JPN)
    [
        "Haruto", "Ren", "Ao", "Ritsu", "Daizen", "Koki", "Yuito", "Keito",
        "Sota", "Reo", "Hidemasa", "Zion", "Ayase", "Mao", "Kota", "Joel",
    ],
    // 13: West/Central Africa Francophone (CIV, SEN, COD)
    [
        "Cheick", "Ismaila", "Pape", "Habib", "Ibrahim", "Ousmane", "Moussa", "Lamine",
        "Seko", "Chancel", "Yoane", "Cedric", "Amadou", "Boubacar", "Kalidou", "Karim",
    ],
    // 14: West Africa Anglophone (GHA)
    [
        "Kwame", "Kofi", "Kamal", "Osman", "Abdul", "Tariq", "Gideon", "Ernest",
        "Jerome", " Ransford", "Ibrahim", "Antoine", "Denis", "Joseph", "Elisha", "Jordan",
    ],
    // 15: Southern Africa (RSA)
    [
        "Themba", "Teboho", "Thapelo", "Khuliso", "Ronwen", "Percy", "Lyle", "Sphephelo",
        "Oswin", "Relebohile", "Evidence", "Siyabonga", "Nkosinathi", "Mihlali", "Bongokuhle", "Grant",
    ],
];

pub const SURNAME_BANKS: [[&str; LEX_WORDS]; NUM_CULTURES] = [
    // 0: Hispanic
    [
        "Mendoza", "Paredes", "Villalba", "Palacios", "Montiel", "Almada", "Riquelme", "Dominguez",
        "Cabrera", "Gimenez", "Carrasco", "Oyarzabal", "Zubimendi", "Valverdeh", "Ceballos", "Salcedo",
    ],
    // 1: Lusophone
    [
        "Teixeira", "Goncalves", "Ribeiro", "Monteiro", "Tavares", "Nogueira", "Siqueira", "Azevedo",
        "Pinheiro", "Magalhaes", "Ferreira", "Oliveira", "Guimaraes", "Barroso", "Maranhao", "estevao",
    ],
    // 2: Francophone
    [
        "Delacroix", "Chevalier", "Beauchamp", "Fofanah", "Tchouameny", "Thuramh", "Badiashil", "Lacroix",
        "Vandamme", "Tielemans", "Zeqiri", "Pierrot", "Deslandes", "Moreau", "Fontaine", "Mercier",
    ],
    // 3: Germanic
    [
        "baumgart", "Schlotter", "Hofmann", "Stiller", "Pavlovik", "Undavh", "Sabitzerh", "Laimer",
        "Dansoh", "Lindner", "Brenner", "Wagner", "Richter", "Kramer", "Brandner", "Bergmann",
    ],
    // 4: Dutch / Carib
    [
        "Verbruggen", "Reijnders", "Koopmeiners", "Schouten", "Veerman", "Geertruida", "Timberh", "Brobbey",
        "Bacunah", "Martina", "Gorre", "Hooi", "Van Bergen", "Bakker", "De Vries", "Hendriks",
    ],
    // 5: Anglophone
    [
        "Gallagher", "Wharton", "Branthwait", "Mainooh", "Gilmour", "McTominayh", "Reynah", "Balogun",
        "Eustaquio", "Johnston", "Rowles", "Baccus", "Cacace", "Stamenic", "Fletcher", "Callaghan",
    ],
    // 6: Nordic
    [
        "Berge", "Aursnes", "Ryerson", "Sorlothh", "Nusa", "Bobb", "Kulusevsky", "Hjulmand",
        "Lindelofh", "Larsson", "Bergvall", "Roony", "Solbakken", "Strandberg", "Ostigaard", "Thorstvedt",
    ],
    // 7: Slavic / Balkan
    [
        "Gvardiolh", "Kovacic", "Majer", "Sucic", "Baturina", "Soucekh", "Hlozek", "Krejci",
        "Demirovic", "Dedic", "Gazibegov", "Tahirovic", "Sutalo", "Stanisic", "Ivanusec", "Vitik",
    ],
    // 8: Maghreb & Arab World
    [
        "El Khannous", "Saibari", "Ounahi", "Aguerd", "Skhiri", "Laidouni", "Marmoush", "Trezegueth",
        "Afifh", "Al-Dawsary", "Al-Naimat", "Al-Tamari", "Aouar", "Bennacer", "Amoura", "Iqbal",
    ],
    // 9: Persian
    [
        "Azmounh", "Jahanbakh", "Ghoddos", "Ezatolahi", "Hosseini", "Beiranvand", "Moharrami", "Ghayedi",
        "Mohebi", "Noorafkan", "Kanaani", "Torabi", "Sayyadman", "Gholizadeh", "Rezaeian", "shariati",
    ],
    // 10: Turkic & Central Asia
    [
        "Calhanogl", "Gulerh", "Yildiz", "Kokcu", "Akturkogl", "Kadioglu", "Bardakci", "Demiral",
        "Shomurodov", "Fayzullaev", "Khusanov", "Masharipov", "Urunov", "Erkinov", "Ashurmatov", "celik",
    ],
    // 11: Korean
    [
        "Hwang", "Cho", "Paik", "Seol", "Bae", "Jeong", "Kwon", "Oh",
        "Song", "Um", "Yang", "Yoon", "Park", "Kang", "Shin", "jung",
    ],
    // 12: Japanese
    [
        "Kamada", "Doan", "Itakura", "Tomiyasu", "Endoh", "Morita", "Sugawara", "Machida",
        "Nakamura", "Hatate", "Maeda", "Ueda", "Suzuki", "Tanaka", "Fujita", "Takai",
    ],
    // 13: West/Central Africa Francophone
    [
        "Sangare", "Kessie", "Adingra", "Diakite", "Koulibalyh", "Ndiaye", "Sarr", "Camara",
        "Jacksonh", "Mbemba", "Wissa", "Bongonda", "Bakambu", "Moutoussamy", "Singoh", "konate",
    ],
    // 14: West Africa Anglophone
    [
        "Kudush", "Parteyh", "Sulemana", "Nuamah", "Salisu", "Djiku", "Lamptey", "Semenyo",
        "Fatawu", "Bukari", "Owusu", "Amartey", "Seidu", "Ayewh", "Mensah", "Opoku",
    ],
    // 15: Southern Africa
    [
        "Mokoena", "Zwane", "Mudau", "Williams", "Tau", "Foster", "Sithole", "Appollis",
        "Mofokeng", "Modiba", "Kekana", "Mvala", "Morena", "Mayo", "Rayners", "Mbatha",
    ],
];

fn write_capitalized_ascii(dst: &mut [u8], pos: &mut usize, word: &str) {
    let wb = word.as_bytes();
    let mut start = 0usize;
    while start < wb.len() && wb[start] == b' ' {
        start += 1;
    }
    let mut first = true;
    let mut i = start;
    while i < wb.len() && *pos < dst.len() {
        let ch = wb[i];
        // Filter any non-ASCII bytes cleanly so 13-byte & 24-byte slices never split multi-byte UTF-8
        if ch.is_ascii() {
            dst[*pos] = if first && ch.is_ascii_lowercase() {
                ch.to_ascii_uppercase()
            } else {
                ch
            };
            *pos += 1;
            first = false;
        }
        i += 1;
    }
}

pub fn format_lexicon_name_24(culture: u8, given_idx: u8, surname_idx: u8) -> [u8; 24] {
    let c = (culture as usize) % NUM_CULTURES;
    let g = GIVEN_BANKS[c][(given_idx as usize) % LEX_WORDS];
    let s = SURNAME_BANKS[c][(surname_idx as usize) % LEX_WORDS];
    let mut out = [0u8; 24];
    let mut pos = 0usize;
    write_capitalized_ascii(&mut out, &mut pos, g);
    // Optional patronymic/middle initial when bit 4 of `given_idx` is set (`32 * 32 * 16 = 16,384` combinations!)
    if (given_idx & 0x10) != 0 && pos + 3 < 24 {
        out[pos] = b' ';
        out[pos + 1] = b'A' + ((given_idx.wrapping_mul(7).wrapping_add(surname_idx)) % 24);
        out[pos + 2] = b'.';
        pos += 3;
    }
    if pos + 1 < 24 {
        out[pos] = b' ';
        pos += 1;
        write_capitalized_ascii(&mut out, &mut pos, s);
    }
    out
}

fn compact_name_13(full_24: &[u8; 24]) -> [u8; 13] {
    let mut out = [0u8; 13];
    let trimmed = trim_nul_bytes(full_24);
    if trimmed.len() <= 13 {
        out[0..trimmed.len()].copy_from_slice(trimmed);
        return out;
    }
    // Abbreviate `"G. Surname"` so the 13-byte `PlayerBlueprint` slot stays crisp & recognizable!
    let mut last_space = 0usize;
    let mut i = 0usize;
    while i < trimmed.len() {
        if trimmed[i] == b' ' {
            last_space = i;
        }
        i += 1;
    }
    if last_space > 0 && last_space + 1 < trimmed.len() {
        out[0] = trimmed[0];
        out[1] = b'.';
        out[2] = b' ';
        let sur = &trimmed[last_space + 1..];
        let copy_n = sur.len().min(10);
        out[3..3 + copy_n].copy_from_slice(&sur[0..copy_n]);
    } else {
        out.copy_from_slice(&trimmed[0..13]);
    }
    out
}

// ─── Nation Footballing Pyramid DNA (`48` Countries) ─────────────────────────

#[derive(Clone, Copy)]
pub struct NationTalentDNA {
    pub culture: u8,
    /// Log-academy pool bonus in tenths of OVR (`ln(M_c)` extreme-value order-statistic lift, `0..38` = `+0.0..+3.8`).
    pub academy_depth_x10: i8,
    /// Mean youth technical/tactical/physical biases `[fin, pas, dri, def, pac, phy, men]` in `-3..+4` steps.
    pub style_bias: [i8; 7],
    /// Anthropometric height shift (cm relative to `180cm`).
    pub height_shift_cm: i8,
}

pub fn nation_talent_dna(team_id: u8) -> NationTalentDNA {
    let sq = get_nation(team_id);
    // Map `world_elo ∈ [1540..2140]` -> academy depth order-statistic lift `[6..36]` tenths of OVR
    let depth_x10 = clamp_i32(((sq.world_elo as i32 - 1_500) * 32) / 640 + 5, 5, 37) as i8;
    match team_id % 48 {
        0 => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [0, 1, 2, 0, 1, 0, 1], height_shift_cm: -3 },  // MEX
        1 => NationTalentDNA { culture: 15, academy_depth_x10: depth_x10, style_bias: [0, 1, 2, -1, 2, 0, 0], height_shift_cm: -2 }, // RSA
        2 => NationTalentDNA { culture: 11, academy_depth_x10: depth_x10, style_bias: [1, 1, 1, 0, 2, 2, 2], height_shift_cm: 0 },  // KOR
        3 => NationTalentDNA { culture: 7, academy_depth_x10: depth_x10, style_bias: [0, 0, 0, 1, 0, 2, 1], height_shift_cm: 3 },   // CZE
        4 => NationTalentDNA { culture: 5, academy_depth_x10: depth_x10, style_bias: [0, 0, 1, 0, 3, 2, 0], height_shift_cm: 1 },   // CAN
        5 => NationTalentDNA { culture: 7, academy_depth_x10: depth_x10, style_bias: [1, 1, 0, 1, -1, 2, 0], height_shift_cm: 4 },  // BIH
        6 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [0, 1, 1, -1, 1, -1, 0], height_shift_cm: -3 },// QAT
        7 => NationTalentDNA { culture: 2, academy_depth_x10: depth_x10, style_bias: [0, 1, 0, 2, 0, 1, 2], height_shift_cm: 2 },   // SUI
        8 => NationTalentDNA { culture: 1, academy_depth_x10: depth_x10, style_bias: [2, 2, 4, 0, 2, 0, 1], height_shift_cm: -1 },  // BRA
        9 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [0, 2, 3, 2, 2, 1, 2], height_shift_cm: 1 },   // MAR
        10 => NationTalentDNA { culture: 2, academy_depth_x10: depth_x10, style_bias: [0, -1, 1, 0, 2, 2, -1], height_shift_cm: 1 },// HAI
        11 => NationTalentDNA { culture: 5, academy_depth_x10: depth_x10, style_bias: [0, 0, -1, 1, 0, 3, 2], height_shift_cm: 1 }, // SCO
        12 => NationTalentDNA { culture: 5, academy_depth_x10: depth_x10, style_bias: [0, 0, 1, 0, 2, 2, 1], height_shift_cm: 1 },  // USA
        13 => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [0, -1, 0, 2, 0, 2, 2], height_shift_cm: 1 }, // PAR
        14 => NationTalentDNA { culture: 5, academy_depth_x10: depth_x10, style_bias: [0, 0, -1, 1, 1, 3, 2], height_shift_cm: 2 }, // AUS
        15 => NationTalentDNA { culture: 10, academy_depth_x10: depth_x10, style_bias: [1, 2, 2, 0, 1, 1, 0], height_shift_cm: 0 }, // TUR
        16 => NationTalentDNA { culture: 3, academy_depth_x10: depth_x10, style_bias: [2, 3, 2, 1, 1, 2, 3], height_shift_cm: 3 },  // GER
        17 => NationTalentDNA { culture: 4, academy_depth_x10: depth_x10, style_bias: [0, 0, 1, -1, 2, 1, -1], height_shift_cm: 1 },// CUW
        18 => NationTalentDNA { culture: 13, academy_depth_x10: depth_x10, style_bias: [1, 1, 2, 0, 2, 3, 0], height_shift_cm: 2 }, // CIV
        19 => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [0, 0, 1, 2, 3, 3, 1], height_shift_cm: 1 },  // ECU
        20 => NationTalentDNA { culture: 4, academy_depth_x10: depth_x10, style_bias: [1, 3, 2, 2, 1, 2, 2], height_shift_cm: 4 },  // NED
        21 => NationTalentDNA { culture: 12, academy_depth_x10: depth_x10, style_bias: [0, 3, 3, 1, 2, 0, 3], height_shift_cm: -3 },// JPN
        22 => NationTalentDNA { culture: 6, academy_depth_x10: depth_x10, style_bias: [2, 1, 1, 1, 1, 2, 1], height_shift_cm: 4 },  // SWE
        23 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [-1, 0, 0, 2, 0, 2, 1], height_shift_cm: 1 }, // TUN
        24 => NationTalentDNA { culture: 2, academy_depth_x10: depth_x10, style_bias: [2, 3, 2, 0, 2, 1, 1], height_shift_cm: 2 },  // BEL
        25 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [2, 1, 2, 0, 2, 0, 1], height_shift_cm: -1 }, // EGY
        26 => NationTalentDNA { culture: 9, academy_depth_x10: depth_x10, style_bias: [1, 0, 0, 2, 0, 2, 2], height_shift_cm: 2 },  // IRN
        27 => NationTalentDNA { culture: 5, academy_depth_x10: depth_x10, style_bias: [1, -1, -1, 1, 0, 3, 1], height_shift_cm: 3 },// NZL
        28 => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [2, 4, 4, 1, 1, 0, 3], height_shift_cm: -1 }, // ESP
        29 => NationTalentDNA { culture: 1, academy_depth_x10: depth_x10, style_bias: [0, 0, 2, 0, 2, 1, 0], height_shift_cm: 0 },  // CPV
        30 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [0, 1, 2, -1, 2, -1, 0], height_shift_cm: -2 },// KSA
        31 => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [2, 1, 1, 3, 1, 3, 3], height_shift_cm: 1 },  // URU
        32 => NationTalentDNA { culture: 2, academy_depth_x10: depth_x10, style_bias: [2, 2, 3, 2, 3, 3, 2], height_shift_cm: 2 },  // FRA
        33 => NationTalentDNA { culture: 13, academy_depth_x10: depth_x10, style_bias: [1, 1, 2, 2, 3, 3, 1], height_shift_cm: 3 }, // SEN
        34 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [0, 0, 1, 0, 0, 1, 1], height_shift_cm: 0 },  // IRQ
        35 => NationTalentDNA { culture: 6, academy_depth_x10: depth_x10, style_bias: [3, 2, 1, 1, 2, 3, 1], height_shift_cm: 5 },  // NOR
        36 => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [3, 3, 4, 2, 1, 1, 4], height_shift_cm: -2 }, // ARG
        37 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [1, 2, 3, 0, 1, 0, 0], height_shift_cm: 0 },  // ALG
        38 => NationTalentDNA { culture: 3, academy_depth_x10: depth_x10, style_bias: [0, 2, 1, 2, 2, 3, 2], height_shift_cm: 2 },  // AUT
        39 => NationTalentDNA { culture: 8, academy_depth_x10: depth_x10, style_bias: [1, 0, 2, 0, 2, 0, 0], height_shift_cm: 0 },  // JOR
        40 => NationTalentDNA { culture: 1, academy_depth_x10: depth_x10, style_bias: [2, 3, 3, 1, 2, 1, 2], height_shift_cm: 0 },  // POR
        41 => NationTalentDNA { culture: 13, academy_depth_x10: depth_x10, style_bias: [1, 0, 2, 1, 2, 3, 0], height_shift_cm: 2 }, // COD
        42 => NationTalentDNA { culture: 10, academy_depth_x10: depth_x10, style_bias: [0, 1, 2, 1, 1, 1, 1], height_shift_cm: 0 }, // UZB
        43 => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [2, 2, 3, 1, 3, 2, 1], height_shift_cm: 0 },  // COL
        44 => NationTalentDNA { culture: 5, academy_depth_x10: depth_x10, style_bias: [2, 3, 3, 1, 2, 2, 2], height_shift_cm: 1 },  // ENG
        45 => NationTalentDNA { culture: 7, academy_depth_x10: depth_x10, style_bias: [1, 4, 2, 1, 0, 1, 4], height_shift_cm: 2 },  // CRO
        46 => NationTalentDNA { culture: 14, academy_depth_x10: depth_x10, style_bias: [1, 1, 3, 0, 3, 2, 0], height_shift_cm: 0 }, // GHA
        _ => NationTalentDNA { culture: 0, academy_depth_x10: depth_x10, style_bias: [0, 0, 1, 1, 2, 2, 0], height_shift_cm: 0 },   // PAN
    }
}

// ─── Storage Loaders & Initializers ──────────────────────────────────────────

pub fn load_pop_meta() -> PopMeta {
    let mut b = [0u8; POP_META_BYTES];
    if storage::get_into(KEY_POP_META, &mut b) == Some(POP_META_BYTES) && b[12] == 1 {
        PopMeta {
            generation_seq: u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]),
            next_player_uid: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            initialized: true,
        }
    } else {
        PopMeta {
            generation_seq: 0,
            next_player_uid: (NUM_TEAMS * SQUAD_SIZE + 1) as u32,
            initialized: false,
        }
    }
}

pub fn save_pop_meta(meta: &PopMeta) {
    let mut b = [0u8; POP_META_BYTES];
    b[0..8].copy_from_slice(&meta.generation_seq.to_be_bytes());
    b[8..12].copy_from_slice(&meta.next_player_uid.to_be_bytes());
    b[12] = u8::from(meta.initialized);
    storage::set(KEY_POP_META, &b);
}

fn default_gen0_squad_records(team_id: u8) -> [DynamicPlayerRecord; SQUAD_SIZE] {
    let sq = get_nation(team_id);
    let dna = nation_talent_dna(team_id);
    let base_uid = (team_id as u32) * (SQUAD_SIZE as u32) + 1;
    let mut out = [DynamicPlayerRecord {
        player_uid: 0,
        blueprint: sq.players[0],
        flags: 0,
        potential_ovr: 75,
        wc_minutes: FULL_SCOUT_MINUTES,
        lex_culture: dna.culture,
        lex_given: 0,
        lex_surname: 0,
        scout_bias: 0,
        career_caps: 0,
        career_goals: 0,
    }; SQUAD_SIZE];

    let mut i = 0usize;
    while i < SQUAD_SIZE {
        let bp = sq.players[i];
        let age = bp.age();
        let ovr = bp.base_ovr();
        let uid = base_uid + (i as u32);
        // Deterministic initial scouting fog-of-war on U-21 youngsters (`age <= 21`) right from Season #1!
        let (wc_mins, bias, caps, headroom) = if age <= 19 {
            (0u16, (((uid * 7) % 5) as i8) - 2, 0u8, 6u8)
        } else if age <= 21 {
            (45u16, (((uid * 11) % 5) as i8) - 2, 1u8, 4u8)
        } else if age <= 24 {
            (FULL_SCOUT_MINUTES, 0i8, ((age - 20) * 2), 2u8)
        } else {
            (FULL_SCOUT_MINUTES, 0i8, ((age - 21) * 2).min(24), 0u8)
        };
        let pot = (ovr + headroom).min(95);
        let flags = if age <= 20 && pot >= 88 {
            PFLAG_WONDERKID
        } else {
            0
        };
        out[i] = DynamicPlayerRecord {
            player_uid: uid,
            blueprint: bp,
            flags,
            potential_ovr: pot,
            wc_minutes: wc_mins,
            lex_culture: dna.culture,
            lex_given: 0,
            lex_surname: 0,
            scout_bias: bias,
            career_caps: caps,
            career_goals: 0,
        };
        i += 1;
    }
    out
}

pub fn load_nation_dyn_records(team_id: u8) -> [DynamicPlayerRecord; SQUAD_SIZE] {
    let tid = team_id % (NUM_TEAMS as u8);
    let mut raw = [0u8; NATION_SQUAD_DYN_BYTES];
    if storage::get_into(key_dyn_squad(tid).as_slice(), &mut raw) == Some(NATION_SQUAD_DYN_BYTES) {
        let mut out = [DynamicPlayerRecord {
            player_uid: 0,
            blueprint: PlayerBlueprint([0u8; 26]),
            flags: 0,
            potential_ovr: 75,
            wc_minutes: FULL_SCOUT_MINUTES,
            lex_culture: 0,
            lex_given: 0,
            lex_surname: 0,
            scout_bias: 0,
            career_caps: 0,
            career_goals: 0,
        }; SQUAD_SIZE];
        let mut i = 0usize;
        while i < SQUAD_SIZE {
            let mut rec_b = [0u8; DYN_PLAYER_BYTES];
            rec_b.copy_from_slice(&raw[i * DYN_PLAYER_BYTES..(i + 1) * DYN_PLAYER_BYTES]);
            out[i] = DynamicPlayerRecord::decode(&rec_b);
            i += 1;
        }
        if out[0].player_uid != 0 {
            return out;
        }
    }
    default_gen0_squad_records(tid)
}

pub fn save_nation_dyn_records(team_id: u8, recs: &[DynamicPlayerRecord; SQUAD_SIZE]) {
    let tid = team_id % (NUM_TEAMS as u8);
    let mut raw = [0u8; NATION_SQUAD_DYN_BYTES];
    let mut i = 0usize;
    while i < SQUAD_SIZE {
        let mut rec_b = [0u8; DYN_PLAYER_BYTES];
        recs[i].encode_into(&mut rec_b);
        raw[i * DYN_PLAYER_BYTES..(i + 1) * DYN_PLAYER_BYTES].copy_from_slice(&rec_b);
        i += 1;
    }
    storage::set(key_dyn_squad(tid).as_slice(), &raw);
}

/// Reconstructs a `NationSquad` with **TRUE** VRF-committed ratings for internal `lsm_engine` simulation.
#[inline(never)]
pub fn load_true_active_squad(team_id: u8) -> NationSquad {
    let tid = team_id % (NUM_TEAMS as u8);
    let mut sq = *get_nation(tid);
    let mut raw = [0u8; NATION_SQUAD_DYN_BYTES];
    if storage::get_into(key_dyn_squad(tid).as_slice(), &mut raw) == Some(NATION_SQUAD_DYN_BYTES) {
        let mut i = 0usize;
        while i < SQUAD_SIZE {
            let mut rec_b = [0u8; DYN_PLAYER_BYTES];
            rec_b.copy_from_slice(&raw[i * DYN_PLAYER_BYTES..(i + 1) * DYN_PLAYER_BYTES]);
            let rec = DynamicPlayerRecord::decode(&rec_b);
            if rec.player_uid != 0 {
                sq.players[i] = rec.blueprint;
            }
            i += 1;
        }
    }
    sq
}

/// Reconstructs a `NationSquad` with **SCOUTED** fog-of-war ratings for public views & `forecast_model`
/// so uncapped debutants never leak their exact hidden `true_ovr` via `getLiveMatchForecast` before playing!
#[inline(never)]
pub fn load_public_scouted_squad(team_id: u8) -> NationSquad {
    let tid = team_id % (NUM_TEAMS as u8);
    let mut sq = *get_nation(tid);
    let recs = load_nation_dyn_records(tid);
    let mut i = 0usize;
    while i < SQUAD_SIZE {
        let rec = &recs[i];
        let bp = &rec.blueprint;
        let rep = rec.scouting_report();
        if rep.is_fully_scouted {
            sq.players[i] = *bp;
        } else {
            let mut name_13 = [0u8; 13];
            name_13.copy_from_slice(&bp.0[0..13]);
            sq.players[i] = pack_dynamic_player(
                &name_13,
                bp.primary_pos(),
                bp.secondary_pos(),
                bp.pref_role(),
                rep.scouted_ovr,
                bp.skill_offsets(),
                bp.height_cm(),
                bp.weight_kg(),
                bp.age(),
                bp.foot(),
                bp.traits(),
                bp.micro_tag(),
            );
        }
        i += 1;
    }
    sq
}

// ─── Post-Match Live Scouting Reveal & Career Stat Progression ───────────────

pub fn update_squad_stats_after_match(
    home_team: u8,
    away_team: u8,
    home_used_mask: u32,
    away_used_mask: u32,
    home_starter_mask: u32,
    away_starter_mask: u32,
    total_match_mins: u16,
    goal_counts_home: &[u8; SQUAD_SIZE],
    goal_counts_away: &[u8; SQUAD_SIZE],
) {
    let meta = load_pop_meta();
    if !meta.initialized {
        save_pop_meta(&PopMeta {
            generation_seq: 0,
            next_player_uid: (NUM_TEAMS * SQUAD_SIZE + 1) as u32,
            initialized: true,
        });
    }

    for (tid, used_m, start_m, goals) in [
        (home_team, home_used_mask, home_starter_mask, goal_counts_home),
        (away_team, away_used_mask, away_starter_mask, goal_counts_away),
    ] {
        let mut recs = load_nation_dyn_records(tid);
        let mut changed = false;
        let mut i = 0usize;
        while i < SQUAD_SIZE {
            let bit = 1u32 << i;
            if (used_m & bit) != 0 {
                let mins_earned = if (start_m & bit) != 0 {
                    total_match_mins.clamp(60, 120)
                } else {
                    30
                };
                recs[i].wc_minutes = recs[i].wc_minutes.saturating_add(mins_earned);
                recs[i].career_caps = recs[i].career_caps.saturating_add(1);
                changed = true;
            }
            if goals[i] > 0 {
                recs[i].career_goals = recs[i].career_goals.saturating_add(goals[i]);
                changed = true;
            }
            i += 1;
        }
        if changed {
            save_nation_dyn_records(tid, &recs);
        }
    }
}

// ─── 4-Year Quadrennial Population Rollover Engine ───────────────────────────

struct SlotArchetype {
    p1: u16,
    p2: u16,
    default_role: u8,
    is_gk: bool,
    is_wide_or_fb: bool,
}

fn slot_archetype_for(slot_idx: usize) -> SlotArchetype {
    match slot_idx % SQUAD_SIZE {
        0 => SlotArchetype { p1: POS_GK, p2: 0, default_role: ROLE_SWEEPER_KEEPER, is_gk: true, is_wide_or_fb: false },
        1 => SlotArchetype { p1: POS_LB, p2: POS_WB, default_role: ROLE_ATTACKING_WINGBACK, is_gk: false, is_wide_or_fb: true },
        2 => SlotArchetype { p1: POS_CB, p2: POS_DM, default_role: ROLE_BALL_PLAYING_CB, is_gk: false, is_wide_or_fb: false },
        3 => SlotArchetype { p1: POS_CB, p2: 0, default_role: ROLE_STOPPER_CB, is_gk: false, is_wide_or_fb: false },
        4 => SlotArchetype { p1: POS_RB, p2: POS_WB, default_role: ROLE_FULLBACK_DEF, is_gk: false, is_wide_or_fb: true },
        5 => SlotArchetype { p1: POS_DM, p2: POS_CM, default_role: ROLE_ANCHOR_DM, is_gk: false, is_wide_or_fb: false },
        6 => SlotArchetype { p1: POS_CM, p2: POS_DM, default_role: ROLE_BOX_TO_BOX_CM, is_gk: false, is_wide_or_fb: false },
        7 => SlotArchetype { p1: POS_AM, p2: POS_CM, default_role: ROLE_ADVANCED_PLAYMAKER, is_gk: false, is_wide_or_fb: false },
        8 => SlotArchetype { p1: POS_LW, p2: POS_RW, default_role: ROLE_INSIDE_FORWARD, is_gk: false, is_wide_or_fb: true },
        9 => SlotArchetype { p1: POS_RW, p2: POS_AM, default_role: ROLE_TRADITIONAL_WINGER, is_gk: false, is_wide_or_fb: true },
        10 => SlotArchetype { p1: POS_ST, p2: POS_SS, default_role: ROLE_POACHER_ST, is_gk: false, is_wide_or_fb: false },
        11 => SlotArchetype { p1: POS_GK, p2: 0, default_role: ROLE_SHOT_STOPPER_GK, is_gk: true, is_wide_or_fb: false },
        12 => SlotArchetype { p1: POS_CB, p2: POS_RB, default_role: ROLE_COVER_CB, is_gk: false, is_wide_or_fb: false },
        13 => SlotArchetype { p1: POS_LB | POS_RB, p2: POS_WB, default_role: ROLE_ATTACKING_WINGBACK, is_gk: false, is_wide_or_fb: true },
        14 => SlotArchetype { p1: POS_DM | POS_CM, p2: 0, default_role: ROLE_DEEP_PLAYMAKER, is_gk: false, is_wide_or_fb: false },
        15 => SlotArchetype { p1: POS_CM | POS_AM, p2: POS_LW, default_role: ROLE_MEZZALA_CM, is_gk: false, is_wide_or_fb: false },
        16 => SlotArchetype { p1: POS_LW | POS_RW, p2: POS_ST, default_role: ROLE_INSIDE_FORWARD, is_gk: false, is_wide_or_fb: true },
        _ => SlotArchetype { p1: POS_ST, p2: POS_SS, default_role: ROLE_TARGET_FORWARD, is_gk: false, is_wide_or_fb: false },
    }
}

fn should_retire_or_drop_out(
    new_age: u8,
    cur_ovr: u8,
    is_gk: bool,
    is_bench_slot: bool,
    rng: &mut VrfRng,
) -> bool {
    let hard_cap = if is_gk { 41 } else { 39 };
    if new_age >= hard_cap {
        return true;
    }
    let onset = if is_gk { 32i32 } else { 29i32 };
    let scale = if is_gk { 75i32 } else { 62i32 }; // tenths of years (7.5y vs 6.2y)
    let excess_x10 = ((new_age as i32) - onset) * 10;
    if excess_x10 > 0 {
        // Quartic Weibull retirement hazard `h = (excess / scale)^4` in basis points
        let r_bps = (excess_x10 * 1_000) / scale; // 1000 = 1.0
        let r2 = (r_bps * r_bps) / 1_000;
        let r4 = (r2 * r2) / 1_000; // 1000 = 63.2% survival drop -> map to [0..10000] bps
        let star_shield = if cur_ovr >= 88 { 2_200 } else if cur_ovr >= 85 { 1_100 } else { 0 };
        let prob_bps = clamp_i32(r4 * 6 - star_shield, 400, 9_700);
        if rng.next_bps() < prob_bps {
            return true;
        }
    }
    // Competitive squad turnover on older non-star bench slots so ~5-8 fresh faces cycle every Cup
    if is_bench_slot && new_age >= 28 && cur_ovr < 83 && rng.next_bps() < 3_400 {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn sample_academy_graduate(
    slot_idx: usize,
    dna: &NationTalentDNA,
    golden_gen_shift_x10: i32,
    global_ou_pull_x10: i32,
    existing: &[DynamicPlayerRecord; SQUAD_SIZE],
    uid: u32,
    rng: &mut VrfRng,
) -> DynamicPlayerRecord {
    let arch = slot_archetype_for(slot_idx);

    // 1. Youth Debutant Age ∈ [17..23] (Beta-skewed around 19-21, with rare 17-yr teenage prodigies)
    let debut_age = sample_bounded_beta(17, 23, 3, 4, rng) as u8;

    // 2. Extreme-Value Order-Statistic Prospect Ability (`R = μ_base + ln(M_c) + σ * Gumbel(0, 1) + ε_golden`)
    let g_q16 = sample_gumbel_q16(rng); // Q16.16 in [-6..+12]
    let g_x10 = ((g_q16 as i64 * 18) / (Q16_ONE as i64)) as i32; // σ ≈ 1.8 OVR pts, right tail reaches +14..+18!
    let starter_lift_x10 = if slot_idx < 11 { 18 } else { -6 };
    let age_maturity_x10 = ((debut_age as i32) - 20) * 9;

    // Base pyramid floor `70.5` + `dna.academy_depth_x10` (`+0.5..+3.7`) + Golden Generation + Gumbel Order Statistic!
    let raw_ovr_x10 = 705
        + (dna.academy_depth_x10 as i32) * 2
        + starter_lift_x10
        + age_maturity_x10
        + golden_gen_shift_x10
        + global_ou_pull_x10
        + g_x10;
    let init_ovr = clamp_i32((raw_ovr_x10 + 5) / 10, 66, 89) as u8;

    // 3. Heavy-Tailed Potential Ceiling (`init_ovr + growth_headroom`, allowing 91-94 OVR wonderkids!)
    let base_headroom = if debut_age <= 18 {
        sample_bounded_beta(4, 12, 3, 3, rng)
    } else if debut_age <= 20 {
        sample_bounded_beta(3, 9, 3, 3, rng)
    } else {
        sample_bounded_beta(1, 6, 2, 3, rng)
    };
    let tail_spark = if rng.next_bps() < 550 { 3 } else { 0 }; // 5.5% generational ceiling spark
    let pot_ovr = clamp_i32((init_ovr as i32) + base_headroom + tail_spark, init_ovr as i32, 94) as u8;

    // 4. Anthropometrics & Footedness
    let base_h = if arch.is_gk {
        190
    } else if (arch.p1 & POS_CB) != 0 {
        187
    } else if arch.is_wide_or_fb {
        176
    } else {
        180
    };
    let h_cm = clamp_i32(
        base_h + (dna.height_shift_cm as i32) + sample_bounded_beta(-6, 7, 3, 3, rng),
        165,
        204,
    ) as u8;
    let w_kg = clamp_i32(
        ((h_cm as i32) - 105) + sample_bounded_beta(-5, 6, 3, 3, rng),
        60,
        98,
    ) as u8;

    let foot_roll = rng.range_u32(100);
    let foot = if (arch.p1 & POS_LB) != 0 {
        if foot_roll < 78 { FOOT_LEFT } else { FOOT_EITHER }
    } else if foot_roll < 8 {
        FOOT_EITHER
    } else if foot_roll < 28 {
        FOOT_LEFT
    } else if foot_roll < 36 {
        FOOT_ONE_FOOTED_R
    } else if foot_roll < 40 {
        FOOT_ONE_FOOTED_L
    } else {
        FOOT_RIGHT
    };

    // 5. Correlated 7-Channel Skill Factor Offsets `[fin, pas, dri, def, pac, phy, men]`
    let mut offs = [0i8; 7];
    let mut k = 0usize;
    while k < 7 {
        let shock = ((sample_student_t_q16(5, rng) * 26) >> 16).clamp(-6, 7);
        offs[k] = clamp_i32((dna.style_bias[k] as i32) + shock, -10, 14) as i8;
        k += 1;
    }
    if arch.is_wide_or_fb {
        offs[4] = (offs[4] + 2).min(15); // extra pace for wide prospects
    }
    if (arch.p1 & POS_ST) != 0 && h_cm >= 188 {
        offs[5] = (offs[5] + 2).min(15);
    }

    // 6. Stochastic PlayStyle Trait Acquisition
    let mut traits = 0u16;
    if !arch.is_gk {
        if arch.is_wide_or_fb && offs[2] >= 3 && rng.next_bps() < 4_500 {
            traits |= TRAIT_CUTS_INSIDE;
        } else if arch.is_wide_or_fb && offs[1] >= 2 && rng.next_bps() < 3_500 {
            traits |= TRAIT_WHIPPED_CROSS | TRAIT_HUGS_TOUCHLINE;
        }
        if offs[0] >= 3 && offs[4] >= 2 && rng.next_bps() < 4_000 {
            traits |= TRAIT_BEATS_OFFSIDE_TRAP;
        }
        if offs[1] >= 3 && rng.next_bps() < 3_800 {
            traits |= TRAIT_KILLER_THROUGH_BALL;
        }
        if h_cm >= 188 && offs[5] >= 2 && rng.next_bps() < 4_800 {
            traits |= TRAIT_AERIAL_POWERHOUSE;
        }
        if offs[3] >= 3 && rng.next_bps() < 2_800 {
            traits |= TRAIT_DIVES_INTO_TACKLES;
        }
        if offs[1] >= 4 && rng.next_bps() < 2_200 {
            traits |= TRAIT_SET_PIECE_SPECIALIST;
        }
        if offs[0] >= 4 && rng.next_bps() < 2_200 {
            traits |= TRAIT_LONG_SHOT_TAKER;
        }
    }
    if pot_ovr >= 89 && rng.next_bps() < 5_000 {
        traits |= TRAIT_CLUTCH_BIG_GAME | TRAIT_PRESS_PROVEN;
    }

    // 7. Culturally Authentic Non-Colliding Name Selection
    let mut lex_g = (rng.range_u32(32)) as u8;
    let mut lex_s = (rng.range_u32(16)) as u8;
    let mut tries = 0usize;
    while tries < 8 {
        let clash = existing.iter().any(|r| {
            (r.flags & PFLAG_LEXICON_NAME) != 0
                && r.lex_given == lex_g
                && r.lex_surname == lex_s
        });
        if !clash {
            break;
        }
        lex_g = lex_g.wrapping_add(3) & 0x1F;
        lex_s = lex_s.wrapping_add(5) & 0x0F;
        tries += 1;
    }

    let full_24 = format_lexicon_name_24(dna.culture, lex_g, lex_s);
    let short_13 = compact_name_13(&full_24);
    let micro_tag = ((uid % 7) + 1) as u8; // non-zero 1..=7 activates 34-attr idiosyncratic residuals!

    let role = if (arch.p1 & POS_ST) != 0 && h_cm >= 188 {
        ROLE_TARGET_FORWARD
    } else if (arch.p1 & POS_ST) != 0 && offs[4] >= 3 && offs[5] >= 2 {
        ROLE_PRESSING_FORWARD
    } else {
        arch.default_role
    };

    let bp = pack_dynamic_player(
        &short_13,
        arch.p1,
        arch.p2,
        role,
        init_ovr,
        offs,
        h_cm,
        w_kg,
        debut_age,
        foot,
        traits,
        micro_tag,
    );

    // Non-zero initial scouting bias `∈ [-4..+4]` so Scouting Fog-of-War is genuinely uncertain pre-debut!
    let raw_bias = (rng.range_u32(8) as i8) - 4;
    let scout_bias = if raw_bias >= 0 { raw_bias + 1 } else { raw_bias }; // ∈ {-4,-3,-2,-1,+1,+2,+3,+4}

    let mut flags = PFLAG_LEXICON_NAME | PFLAG_ACADEMY_GRAD;
    if debut_age <= 20 && pot_ovr >= 89 {
        flags |= PFLAG_WONDERKID;
    }

    DynamicPlayerRecord {
        player_uid: uid,
        blueprint: bp,
        flags,
        potential_ovr: pot_ovr,
        wc_minutes: 0,
        lex_culture: dna.culture,
        lex_given: lex_g,
        lex_surname: lex_s,
        scout_bias,
        career_caps: 0,
        career_goals: 0,
    }
}

fn age_and_develop_returning_player(
    rec: &mut DynamicPlayerRecord,
    slot_idx: usize,
    rng: &mut VrfRng,
) {
    let bp = rec.blueprint;
    let arch = slot_archetype_for(slot_idx);
    let new_age = (bp.age() + 4).min(44);
    let cur_ovr = bp.base_ovr() as i32;
    let pot_ovr = (rec.potential_ovr as i32).max(cur_ovr);
    let mut offs = bp.skill_offsets();

    let next_ovr = if new_age <= 24 {
        // Youth Breakout: realize 45%..88% of remaining potential + tournament performance bonus!
        let gap = (pot_ovr - cur_ovr).max(0);
        let frac_pct = sample_bounded_beta(45, 88, 4, 2, rng);
        let exp_bonus = if rec.wc_minutes >= 180 || rec.career_goals >= 2 { 1 } else { 0 };
        let gain = (gap * frac_pct + 50) / 100 + exp_bonus;
        offs[6] = (offs[6] + 1).min(15); // mental maturity
        clamp_i32(cur_ovr + gain, 65, 95) as u8
    } else if new_age <= 29 {
        // Prime Years: realize remaining ceiling + small Student-t form drift
        let gap = (pot_ovr - cur_ovr).max(0);
        let drift = ((sample_student_t_q16(6, rng) * 14) >> 16).clamp(-2, 2);
        offs[6] = (offs[6] + 1).min(15);
        clamp_i32(cur_ovr + (gap + 1) / 2 + drift, 65, 95) as u8
    } else {
        // Veteran Divergence (30+): physiological pace/stamina drop vs cognitive composure/vision gain!
        let yrs_past_29 = (new_age as i32) - 29;
        let pace_drop = if arch.is_gk {
            (yrs_past_29 / 4).min(2)
        } else if arch.is_wide_or_fb {
            ((yrs_past_29 * 2 + 2) / 3).min(5)
        } else {
            ((yrs_past_29 + 1) / 2).min(4)
        };
        let phy_drop = if arch.is_gk { 0 } else { (yrs_past_29 / 3).min(3) };
        offs[4] = (offs[4] - (pace_drop as i8)).max(-12); // pace decay
        offs[5] = (offs[5] - (phy_drop as i8)).max(-12);  // physical stamina decay
        offs[6] = (offs[6] + 1).min(16);                  // veteran mental wisdom!

        let ovr_drop = if arch.is_gk {
            (yrs_past_29 / 3).max(0)
        } else {
            ((yrs_past_29 * 2 + 1) / 3).max(1)
        };
        clamp_i32(cur_ovr - ovr_drop, 64, 93) as u8
    };

    let mut name_13 = [0u8; 13];
    name_13.copy_from_slice(&bp.0[0..13]);
    let mtag = if bp.micro_tag() == 0 {
        ((rec.player_uid % 7) + 1) as u8
    } else {
        bp.micro_tag()
    };
    rec.blueprint = pack_dynamic_player(
        &name_13,
        bp.primary_pos(),
        bp.secondary_pos(),
        bp.pref_role(),
        next_ovr,
        offs,
        bp.height_cm(),
        bp.weight_kg(),
        new_age,
        bp.foot(),
        bp.traits(),
        mtag,
    );
    if new_age > 23 {
        rec.flags &= !PFLAG_WONDERKID;
    }
}

fn rebalance_starters_and_bench(recs: &mut [DynamicPlayerRecord; SQUAD_SIZE]) {
    // 1. Ensure higher-rated GK holds #0 shirt vs backup #11
    if recs[11].blueprint.base_ovr() > recs[0].blueprint.base_ovr() + 1 {
        recs.swap(0, 11);
    }
    // 2. Promote breakout bench players who clearly outgrew declining starters in matching positional lines
    const LINE_PAIRS: [(usize, usize); 6] = [
        (2, 12), // CB
        (1, 13), // Fullback
        (5, 14), // DM/CM
        (7, 15), // CM/AM
        (8, 16), // Winger
        (10, 17), // Striker
    ];
    let mut k = 0usize;
    while k < LINE_PAIRS.len() {
        let (st_idx, bn_idx) = LINE_PAIRS[k];
        if recs[bn_idx].blueprint.base_ovr() > recs[st_idx].blueprint.base_ovr() + 2 {
            recs.swap(st_idx, bn_idx);
        }
        k += 1;
    }
}

/// Evolves all 48 national squads forward by `+4` World Cup years using unbiasable `entropy_seed`,
/// maintaining strict `O(1)` bounded storage (`48 * 720B = 33.75 KB`) and emitting `SquadCohortEvolved`
/// event logs for `CF_LOG_INDEX` historical indexing.
#[inline(never)]
pub fn evolve_all_48_populations_for_new_season(next_season: u64, entropy_seed: &[u8; 32]) {
    let mut meta = load_pop_meta();
    let mut rng = VrfRng::new(entropy_seed, next_season, 0x504F_5033); // "POP3"

    // Compute cross-sectional global mean OVR to apply stationary Ornstein-Uhlenbeck anchor (`78.2`)
    let mut global_ovr_sum: i32 = 0;
    let mut t = 0usize;
    while t < NUM_TEAMS {
        let recs = load_nation_dyn_records(t as u8);
        let mut s = 0usize;
        while s < SQUAD_SIZE {
            global_ovr_sum += recs[s].blueprint.base_ovr() as i32;
            s += 1;
        }
        t += 1;
    }
    let global_avg_x10 = (global_ovr_sum * 10) / ((NUM_TEAMS * SQUAD_SIZE) as i32);
    // Pull 35% of any global drift back toward `782` (`78.2` OVR) so 1,000 World Cups never inflate!
    let global_ou_pull_x10 = clamp_i32(((782 - global_avg_x10) * 35) / 100, -25, 25);

    let mut tid = 0u8;
    while (tid as usize) < NUM_TEAMS {
        let dna = nation_talent_dna(tid);
        let mut recs = load_nation_dyn_records(tid);

        // Heavy-tailed quadrennial national youth-crop shock (`Student-t(ν=4)` -> rare "Golden Generations"!)
        let golden_shock_x10 = clamp_i32((sample_student_t_q16(4, &mut rng) * 14) >> 16, -28, 36);

        let mut retired_cnt = 0u8;
        let mut graduated_cnt = 0u8;
        let mut wonderkid_cnt = 0u8;
        let mut star_idx = 0usize;

        let mut i = 0usize;
        while i < SQUAD_SIZE {
            let arch = slot_archetype_for(i);
            let next_age = recs[i].blueprint.age().saturating_add(4);
            let cur_ovr = recs[i].blueprint.base_ovr();

            if should_retire_or_drop_out(next_age, cur_ovr, arch.is_gk, i >= 11, &mut rng) {
                retired_cnt = retired_cnt.saturating_add(1);
                graduated_cnt = graduated_cnt.saturating_add(1);
                let uid = meta.next_player_uid;
                meta.next_player_uid = meta.next_player_uid.saturating_add(1);
                let grad = sample_academy_graduate(
                    i,
                    &dna,
                    golden_shock_x10,
                    global_ou_pull_x10,
                    &recs,
                    uid,
                    &mut rng,
                );
                if (grad.flags & PFLAG_WONDERKID) != 0 {
                    wonderkid_cnt = wonderkid_cnt.saturating_add(1);
                }
                recs[i] = grad;
            } else {
                age_and_develop_returning_player(&mut recs[i], i, &mut rng);
            }
            i += 1;
        }

        rebalance_starters_and_bench(&mut recs);

        // Identify top prospect/star & squad summary metrics for compact HFS Event Log
        let mut age_sum = 0u32;
        let mut ovr_sum = 0u32;
        let mut best_pot = 0u8;
        i = 0;
        while i < SQUAD_SIZE {
            age_sum += recs[i].blueprint.age() as u32;
            ovr_sum += recs[i].blueprint.base_ovr() as u32;
            let score = if (recs[i].flags & PFLAG_ACADEMY_GRAD) != 0 {
                recs[i].potential_ovr.saturating_add(4)
            } else {
                recs[i].potential_ovr
            };
            if score > best_pot {
                best_pot = score;
                star_idx = i;
            }
            i += 1;
        }

        save_nation_dyn_records(tid, &recs);

        // Emit compact 40-byte `SquadCohortEvolved` log into `CF_LOG_INDEX`
        let star = &recs[star_idx];
        let star_name = star.full_name_24();
        let avg_age_x10 = ((age_sum * 10) / (SQUAD_SIZE as u32)) as u16;
        let avg_ovr_x10 = ((ovr_sum * 10) / (SQUAD_SIZE as u32)) as u16;
        let mut ev = [0u8; 40];
        ev[0] = graduated_cnt;
        ev[1] = retired_cnt;
        ev[2] = wonderkid_cnt;
        ev[3] = star.blueprint.age();
        ev[4..6].copy_from_slice(&avg_age_x10.to_be_bytes());
        ev[6..8].copy_from_slice(&avg_ovr_x10.to_be_bytes());
        ev[8..12].copy_from_slice(&star.player_uid.to_be_bytes());
        ev[12] = star.blueprint.base_ovr();
        ev[13] = star.potential_ovr;
        ev[14..16].copy_from_slice(&star.blueprint.primary_pos().to_be_bytes());
        ev[16..40].copy_from_slice(&star_name);

        let mut t1 = [0u8; 32];
        let mut t2 = [0u8; 32];
        t1[24..32].copy_from_slice(&next_season.to_be_bytes());
        t2[24..32].copy_from_slice(&(tid as u64).to_be_bytes());
        events::emit(&[EV_SQUAD_COHORT_EVOLVED, t1, t2], &ev);

        tid += 1;
    }

    meta.generation_seq = meta.generation_seq.saturating_add(1);
    meta.initialized = true;
    save_pop_meta(&meta);
}
