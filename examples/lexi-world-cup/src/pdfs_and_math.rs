//! Deterministic `#![no_std]` Fixed-Point Math (`Q16.16`), `ChaCha20` VRF Stream Expander,
//! and the 7 Domain-Specific Probability Distribution Samplers (`Gumbel`, `Student-t`,
//! `Log-Normal`, `Shifted Ex-Gaussian`, `4-Parameter Bounded Beta`, `Weibull Hazard`,
//! and `Ordered Logistic`) — 100% free of floating-point instructions.

#![deny(clippy::float_arithmetic)]

/// `1.0` in `Q16.16` fixed-point (`65,536`).
pub const Q16_ONE: i32 = 65_536;
/// `1.0` in basis points (`10,000`).
pub const BPS_ONE: i32 = 10_000;
/// `ln(2)` in `Q16.16` (`0.69314718056 * 65536 = 45,426`).
pub const LN2_Q16: i32 = 45_426;

// ─── Cryptographic ChaCha20 Stream Expander Over Threshold-VRF Seed Γ_w ──────

/// Deterministic `ChaCha20` CSPRNG keyed by a 256-bit `vrf-beacon` output `Γ_w`,
/// match identifier, and window sequence.
#[derive(Clone)]
pub struct VrfRng {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    buf: [u32; 16],
    idx: usize,
}

impl VrfRng {
    pub fn new(vrf_gamma_32: &[u8; 32], match_id: u64, window_seq: u32) -> Self {
        let mut key = [0u32; 8];
        let mut i = 0;
        while i < 8 {
            let off = i * 4;
            key[i] = u32::from_le_bytes([
                vrf_gamma_32[off],
                vrf_gamma_32[off + 1],
                vrf_gamma_32[off + 2],
                vrf_gamma_32[off + 3],
            ]);
            i += 1;
        }
        let nonce = [
            (match_id & 0xFFFF_FFFF) as u32,
            (match_id >> 32) as u32,
            window_seq,
        ];
        let mut rng = Self {
            key,
            nonce,
            counter: 0,
            buf: [0u32; 16],
            idx: 16,
        };
        rng.refill();
        rng
    }

    #[inline]
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);

        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    fn refill(&mut self) {
        let mut st: [u32; 16] = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter,
            self.nonce[0],
            self.nonce[1],
            self.nonce[2],
        ];
        let init = st;
        let mut r = 0;
        while r < 10 {
            Self::quarter_round(&mut st, 0, 4, 8, 12);
            Self::quarter_round(&mut st, 1, 5, 9, 13);
            Self::quarter_round(&mut st, 2, 6, 10, 14);
            Self::quarter_round(&mut st, 3, 7, 11, 15);

            Self::quarter_round(&mut st, 0, 5, 10, 15);
            Self::quarter_round(&mut st, 1, 6, 11, 12);
            Self::quarter_round(&mut st, 2, 7, 8, 13);
            Self::quarter_round(&mut st, 3, 4, 9, 14);
            r += 1;
        }
        let mut i = 0;
        while i < 16 {
            self.buf[i] = st[i].wrapping_add(init[i]);
            i += 1;
        }
        self.counter = self.counter.wrapping_add(1);
        self.idx = 0;
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        if self.idx >= 16 {
            self.refill();
        }
        let v = self.buf[self.idx];
        self.idx += 1;
        v
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let lo = self.next_u32() as u64;
        let hi = self.next_u32() as u64;
        (hi << 32) | lo
    }

    /// Open-interval 16-bit uniform `u ∈ [1, 65535]` representing `p = u / 65536 ∈ (0, 1)`.
    #[inline]
    pub fn next_open_u16(&mut self) -> u32 {
        (self.next_u32() & 0xFFFF).clamp(1, 65_535)
    }

    /// Open-interval 32-bit uniform `u ∈ [1, u32::MAX - 1]` representing `p = u / 2^32 ∈ (2.3e-10, 1 - 2.3e-10)`.
    /// Eliminates 16-bit upper-tail quantization across `Exp(1)`, `Gumbel`, `Normal`, `Student-t`, and `Logistic`.
    #[inline]
    pub fn next_open_u32(&mut self) -> u32 {
        self.next_u32().clamp(1, u32::MAX - 1)
    }

    /// Uniform integer in `[0, bound)` (returns `0` if `bound <= 1`).
    #[inline]
    pub fn range_u32(&mut self, bound: u32) -> u32 {
        if bound <= 1 {
            return 0;
        }
        ((self.next_u32() as u64 * bound as u64) >> 32) as u32
    }

    /// Uniform basis-point draw in `[0, 10_000)`.
    #[inline]
    pub fn next_bps(&mut self) -> i32 {
        self.range_u32(10_000) as i32
    }
}

// ─── Exact Fixed-Point Elementary Functions (`Q16.16`, Zero Floats) ──────────

#[inline]
pub const fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[inline]
pub const fn mul_q16(a: i32, b: i32) -> i32 {
    (((a as i64) * (b as i64)) >> 16) as i32
}

#[inline]
pub const fn div_q16(num: i32, den: i32) -> i32 {
    if den == 0 {
        return 0;
    }
    (((num as i64) << 16) / (den as i64)) as i32
}

/// Exact integer floor square root `⌊√x⌋`.
#[inline]
pub fn isqrt_u64(x: u64) -> u64 {
    if x <= 1 {
        return x;
    }
    let shift = (63 - x.leading_zeros()) & !1;
    let mut bit = 1u64 << shift;
    let mut res = 0u64;
    let mut rem = x;
    while bit != 0 {
        let cand = res + bit;
        if rem >= cand {
            rem -= cand;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Euclidean distance `√(dx² + dy²)` in integer units (e.g. decimeters).
#[inline]
pub fn hypot_i32(dx: i32, dy: i32) -> i32 {
    let x2 = (dx as i64) * (dx as i64);
    let y2 = (dy as i64) * (dy as i64);
    isqrt_u64((x2 + y2) as u64) as i32
}

/// Natural logarithm `ln(x_q16)` in `Q16.16` for `x_q16 > 0`.
/// Normalizes `x = 2^k * m` with `m ∈ [1.0, 2.0)` (`[65536, 131072)`) and evaluates
/// the high-accuracy Padé/atanh series `ln(m) = 2 * (z + z³/3 + z⁵/5 + z⁷/7)` for `z = (m - 1)/(m + 1)`.
#[inline(never)]
pub fn ln_q16(x_q16: i32) -> i32 {
    if x_q16 <= 1 {
        return -16 * LN2_Q16;
    }
    let ux = x_q16 as u32;
    let msb = 31 - ux.leading_zeros() as i32;
    let k = msb - 16;
    let m_q16: i64 = if k >= 0 {
        (ux >> k) as i64
    } else {
        (ux << (-k)) as i64
    };
    // z = (m - 1) / (m + 1) in Q16.16; since m ∈ [1, 2), z ∈ [0, 1/3) = [0, 21845]
    let z = ((m_q16 - 65_536) << 16) / (m_q16 + 65_536);
    let z2 = (z * z) >> 16;
    let z3 = (z2 * z) >> 16;
    let z5 = (z3 * z2) >> 16;
    let z7 = (z5 * z2) >> 16;
    let ln_m = 2 * (z + z3 / 3 + z5 / 5 + z7 / 7);
    k * LN2_Q16 + (ln_m as i32)
}

/// Exponential `exp(x_q16)` in `Q16.16`, clamped cleanly to `[1, i32::MAX / 2]`.
#[inline(never)]
pub fn exp_q16(x_q16: i32) -> i32 {
    let xc = clamp_i32(x_q16, -12 * LN2_Q16, 13 * LN2_Q16);
    // Split xc = k * ln(2) + r where r ∈ [-ln(2)/2, +ln(2)/2]
    let k = if xc >= 0 {
        (xc + LN2_Q16 / 2) / LN2_Q16
    } else {
        (xc - LN2_Q16 / 2) / LN2_Q16
    };
    let r = (xc - k * LN2_Q16) as i64;
    let r2 = (r * r) >> 16;
    let r3 = (r2 * r) >> 16;
    let r4 = (r3 * r) >> 16;
    let r5 = (r4 * r) >> 16;
    // 5th-order Taylor on |r| <= 0.3466 (error < 2e-6)
    let exp_r = 65_536 + r + (r2 / 2) + (r3 / 6) + (r4 / 24) + (r5 / 120);
    let shifted = if k >= 0 {
        exp_r << (k as u32)
    } else {
        exp_r >> ((-k) as u32)
    };
    clamp_i32(shifted as i32, 1, 1_073_741_823)
}

/// Logistic sigmoid `σ(x_q16)` returning basis points `[1..9999]`.
#[inline]
pub fn sigmoid_bps(x_q16: i32) -> i32 {
    let neg_e = exp_q16(-clamp_i32(x_q16, -8 * Q16_ONE, 8 * Q16_ONE)) as i64;
    let p = (10_000i64 * 65_536) / (65_536 + neg_e);
    clamp_i32(p as i32, 1, 9_999)
}

/// Smooth `GELU(x)` activation in `Q16.16` for residual `LSM` neural layers:
/// `GELU(x) ≈ x * σ(1.702 * x)`.
#[inline]
pub fn gelu_q16(x_q16: i32) -> i32 {
    let scaled = mul_q16(x_q16, 111_542); // 1.702 * 65536
    let sig_bps = sigmoid_bps(scaled) as i64;
    (((x_q16 as i64) * sig_bps) / 10_000) as i32
}

/// First-quadrant `sin(θ)` table in `Q16.16` for `0..=16` (`0°..=90°` in steps of `5.625°`).
const SIN_Q16_QUAD: [i32; 17] = [
    0, 6_424, 12_785, 19_024, 25_080, 30_893, 36_410, 41_576, 46_341, 50_660, 54_491, 57_798,
    60_547, 62_714, 64_277, 65_220, 65_536,
];

/// `(sin, cos)` in `Q16.16` where `turn16 ∈ 0..65536` maps `[0, 2π)`.
pub fn sin_cos_turn16(turn16: u16) -> (i32, i32) {
    let sin_fn = |t: u16| -> i32 {
        let quad = (t >> 14) & 3;
        let rem = (t & 0x3FFF) as i32; // 0..16384
        let qpos = if (quad & 1) == 1 { 16_384 - rem } else { rem };
        let idx = (qpos >> 10) as usize; // 0..16
        let frac = qpos & 0x3FF; // 0..1024
        let v0 = SIN_Q16_QUAD[idx];
        let v1 = SIN_Q16_QUAD[if idx < 16 { idx + 1 } else { 16 }];
        let mag = v0 + (((v1 - v0) * frac) >> 10);
        if quad >= 2 { -mag } else { mag }
    };
    let s = sin_fn(turn16);
    let c = sin_fn(turn16.wrapping_add(16_384));
    (s, c)
}

/// `(sin, cos)` in `Q16.16` for degrees `deg ∈ (-3600..3600)` (in integer degrees).
#[inline]
pub fn sin_cos_deg(deg: i32) -> (i32, i32) {
    let norm = deg.rem_euclid(360) as u32;
    let turn16 = ((norm * 65_536) / 360) as u16;
    sin_cos_turn16(turn16)
}

/// Approximate integer `atan2(dy, dx)` in degrees `[0, 360)`.
pub fn atan2_deg(dy: i32, dx: i32) -> i32 {
    if dx == 0 && dy == 0 {
        return 0;
    }
    let ax = dx.unsigned_abs() as i64;
    let ay = dy.unsigned_abs() as i64;
    // Octant rational approximation accurate to ~0.3°
    let (mn, mx) = if ax < ay { (ax, ay) } else { (ay, ax) };
    let r_q16 = (mn << 16) / mx; // [0..65536]
    // deg_oct ≈ 45 * r - r*(1-r)*15.6 => 45*r + 15.6*r*(1-r)? Wait: atan(1)=45°, atan(0.5)=26.565°:
    // 45*0.5 + 16.25*(0.5)*(0.5) = 22.5 + 4.06 = 26.56°!
    let one_minus = 65_536 - r_q16;
    let prod = (r_q16 * one_minus) >> 16;
    let oct_deg = ((45 * r_q16 + ((65 * prod) >> 2)) + 32_768) >> 16;
    let q_deg = if ax < ay { 90 - oct_deg } else { oct_deg } as i32;
    let deg = if dx >= 0 && dy >= 0 {
        q_deg
    } else if dx < 0 && dy >= 0 {
        180 - q_deg
    } else if dx < 0 && dy < 0 {
        180 + q_deg
    } else {
        (360 - q_deg) % 360
    };
    deg.rem_euclid(360)
}

/// Shortest signed angular difference `(a - b)` in `[-180, +180]` degrees.
#[inline]
pub fn angle_diff_deg(a: i32, b: i32) -> i32 {
    let d = (a - b).rem_euclid(360);
    if d > 180 { d - 360 } else { d }
}

// ─── The 7 Best-Fit Soccer Error Probability Distribution Samplers ───────────

/// Base helper: Exact 32-bit `-ln(u / 2^32)` in `Q16.16` for `u ∈ [1, u32::MAX - 1]` (`∈ (0, 22.18]`).
#[inline(never)]
pub fn neg_ln_unit_u32_q16(u_open: u32) -> i32 {
    let ux = u_open.clamp(1, u32::MAX - 1);
    let msb = 31 - ux.leading_zeros() as i32; // 0..=31
    let k = msb - 32; // -32..=-1
    let m_q16: i64 = if msb >= 16 {
        (ux >> (msb - 16)) as i64
    } else {
        (ux << (16 - msb)) as i64
    };
    let z = ((m_q16 - 65_536) << 16) / (m_q16 + 65_536);
    let z2 = (z * z) >> 16;
    let z3 = (z2 * z) >> 16;
    let z5 = (z3 * z2) >> 16;
    let z7 = (z5 * z2) >> 16;
    let ln_m = 2 * (z + z3 / 3 + z5 / 5 + z7 / 7);
    let ln_u = k * LN2_Q16 + (ln_m as i32);
    (-ln_u).max(1)
}

/// Base helper: Exact 32-bit `Exp(1)` random variable `-ln(U)` in `Q16.16` (`> 0`, smooth up to `22.18`).
#[inline]
pub fn sample_exp1_q16(rng: &mut VrfRng) -> i32 {
    neg_ln_unit_u32_q16(rng.next_open_u32()).max(16)
}

/// **PDF #1 — Standard `Gumbel(0, 1)` & `Gumbel-Max` Categorical Sampler:**
/// `G = -ln(-ln(U))` in `Q16.16` from 32-bit uniform `U`, isolating deterministic `LSM` utility `u_k`
/// from cognitive temperature `temp_bps` (`k* = argmax_k (u_k * 10000 / temp_bps + G_k)`).
#[inline]
pub fn sample_gumbel_q16(rng: &mut VrfRng) -> i32 {
    let e1 = sample_exp1_q16(rng);
    clamp_i32(-ln_q16(e1), -6 * Q16_ONE, 12 * Q16_ONE)
}

#[inline(never)]
pub fn gumbel_max_select(utilities_q16: &[i32], temp_bps: i32, rng: &mut VrfRng) -> usize {
    let temp = clamp_i32(temp_bps, 800, 30_000) as i64;
    let mut best_idx = 0usize;
    let mut best_score = i64::MIN;
    let mut i = 0usize;
    while i < utilities_q16.len() {
        let scaled_u = ((utilities_q16[i] as i64) * 10_000) / temp;
        let g = sample_gumbel_q16(rng) as i64;
        let score = scaled_u + g;
        if score > best_score {
            best_score = score;
            best_idx = i;
        }
        i += 1;
    }
    best_idx
}

/// Exact integer Box-Muller `Normal(0, 1)` draw in `Q16.16`: `Z = √(2 * Exp(1)) * cos(2π U)`.
#[inline(never)]
pub fn sample_standard_normal_q16(rng: &mut VrfRng) -> i32 {
    let two_e = (sample_exp1_q16(rng) as u64) * 2; // Q16.16
    // √(two_e_q16) in Q16.16 = isqrt(two_e << 16)
    let r_q16 = isqrt_u64(two_e << 16) as i32;
    let turn = (rng.next_u32() & 0xFFFF) as u16;
    let (_, c_q16) = sin_cos_turn16(turn);
    clamp_i32(mul_q16(r_q16, c_q16), -5 * Q16_ONE, 5 * Q16_ONE)
}

/// **PDF #2 — Heavy-Tailed `Student-t(ν)` Sampler (`Q16.16`, supporting both odd & even `ν ∈ [3..12]`):**
/// Exact analytical ratio `T_ν = Z / √(χ²_ν / ν)` where `χ²_ν = 2 * Σ_{j=1}^{⌊ν/2⌋} Exp_j(1) + (ν mod 2) * Z_0²`.
/// Models tight elite passing/shooting precision with authentic heavy-tail shanks & screamers.
#[inline(never)]
pub fn sample_student_t_q16(dof_nu: u8, rng: &mut VrfRng) -> i32 {
    let nu = clamp_i32(dof_nu as i32, 3, 12);
    let z_q16 = sample_standard_normal_q16(rng);
    let pairs = (nu / 2) as usize;
    let mut chi2_q16: i64 = 0;
    let mut j = 0usize;
    while j < pairs {
        chi2_q16 += 2 * (sample_exp1_q16(rng) as i64);
        j += 1;
    }
    if (nu & 1) == 1 {
        let z_odd = sample_standard_normal_q16(rng) as i64;
        chi2_q16 += (z_odd * z_odd) >> 16;
    }
    let avg_q16 = (chi2_q16 / (nu as i64)).max(1024) as u64;
    let denom_q16 = isqrt_u64(avg_q16 << 16).max(4096) as i32;
    clamp_i32(div_q16(z_q16, denom_q16), -9 * Q16_ONE, 9 * Q16_ONE)
}

/// **PDF #3 — Right-Skewed `Log-Normal(μ, σ)` Sampler (Strictly `> 0`, in `Q16.16`):**
/// Models first-touch cushion distance and trap spill radius (`≥ 0m`).
#[inline(never)]
pub fn sample_lognormal_q16(mu_q16: i32, sigma_q16: i32, rng: &mut VrfRng) -> i32 {
    let z = sample_standard_normal_q16(rng);
    let exponent = mu_q16.saturating_add(mul_q16(sigma_q16, z));
    exp_q16(exponent)
}

/// **PDF #4 — `Shifted Ex-Gaussian(τ_min, μ, σ, λ_tail)` Reaction Latency (in milliseconds):**
/// `τ = τ_min + max(0, μ + σ * Z) + mean_tail_ms * Exp(1)`
/// Models GK save reaction, defender turn-inertia delay, and offside run timing.
#[inline(never)]
pub fn sample_shifted_ex_gaussian_ms(
    tau_min_ms: i32,
    mu_ms: i32,
    sigma_ms: i32,
    mean_tail_ms: i32,
    rng: &mut VrfRng,
) -> i32 {
    let z_q16 = sample_standard_normal_q16(rng);
    let gauss_part = (mu_ms + (((sigma_ms as i64) * (z_q16 as i64)) >> 16) as i32).max(0);
    let e_q16 = sample_exp1_q16(rng);
    let exp_tail = (((mean_tail_ms.max(0) as i64) * (e_q16 as i64)) >> 16) as i32;
    clamp_i32(tau_min_ms + gauss_part + exp_tail, tau_min_ms, 2_500)
}

/// **PDF #5 — `4-Parameter Bounded Beta(min_val, max_val, α, β)` Sampler:**
/// Uses exact Gamma-sum ratio `G_α / (G_α + G_β)` to guarantee hard biomechanical bounds
/// `[min_val, max_val]` while supporting left-skewed, symmetric, or right-skewed profiles.
#[inline(never)]
pub fn sample_bounded_beta(
    min_val: i32,
    max_val: i32,
    alpha_units: u8,
    beta_units: u8,
    rng: &mut VrfRng,
) -> i32 {
    if max_val <= min_val {
        return min_val;
    }
    let a = alpha_units.clamp(1, 8) as usize;
    let b = beta_units.clamp(1, 8) as usize;
    let mut ga: i64 = 0;
    let mut gb: i64 = 0;
    let mut i = 0;
    while i < a {
        ga += sample_exp1_q16(rng) as i64;
        i += 1;
    }
    let mut j = 0;
    while j < b {
        gb += sample_exp1_q16(rng) as i64;
        j += 1;
    }
    let tot = (ga + gb).max(1);
    let span = (max_val - min_val) as i64;
    min_val + ((span * ga) / tot) as i32
}

/// **PDF #6 — `Weibull Proportional Hazard` Wear-Out Survival Check:**
/// Evaluates `h = (load / η)^k * mult_bps` for `k = 3` (tissue fatigue wear-out),
/// returning `true` if a non-contact soft-tissue pull triggers on this explosive sprint.
#[inline]
pub fn sample_weibull_injury_trigger(
    fatigue_load_bps: i32,
    scale_eta_bps: i32,
    susceptibility_mult_bps: i32,
    rng: &mut VrfRng,
) -> bool {
    let load = clamp_i32(fatigue_load_bps, 0, 10_000) as i64;
    let eta = clamp_i32(scale_eta_bps, 2_500, 20_000) as i64;
    // Cubic wear-out ratio (load / eta)^3 in basis points (scaled to realistic per-sprint hazard)
    let r_bps = (load * 10_000) / eta;
    let r2_bps = (r_bps * r_bps) / 10_000;
    let r3_bps = (r2_bps * r_bps) / 10_000;
    // Base per-high-load-event hazard at load == eta is 1.2% (120 / 100_000)
    let haz_100k = (r3_bps * 120 * (susceptibility_mult_bps.max(1000) as i64)) / 100_000_000;
    if haz_100k <= 0 {
        return false;
    }
    (rng.range_u32(100_000) as i64) < haz_100k
}

/// **PDF #7 — `Ordered Logistic (Cumulative Logit)` Threshold Classifier:**
/// Adds exact 32-bit `Logistic(0, 1)` shock `ε = ln(U / (1 - U))` in `Q16.16` to latent severity
/// `latent_xi_q16` and returns category `0..=cutpoints.len()` (e.g. `0=Clean, 1=Foul, 2=YC, 3=RC`).
pub fn sample_ordered_logistic(latent_xi_q16: i32, cutpoints_q16: &[i32], rng: &mut VrfRng) -> usize {
    let u = rng.next_open_u32(); // [1..u32::MAX - 1]
    let comp = u32::MAX - u;     // [1..u32::MAX - 1] = 2^32 - 1 - u ≈ (1 - U) * 2^32
    // ln(U / (1 - U)) = (-ln(1 - U)) - (-ln(U))
    let eps_q16 = neg_ln_unit_u32_q16(comp) - neg_ln_unit_u32_q16(u);
    let y = latent_xi_q16.saturating_add(eps_q16);
    let mut cat = 0usize;
    while cat < cutpoints_q16.len() {
        if y >= cutpoints_q16[cat] {
            cat += 1;
        } else {
            break;
        }
    }
    cat
}
