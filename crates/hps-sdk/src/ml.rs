//! Deterministic `#![no_std]` Quantized TinyML & Fixed-Point Linear Algebra SDK (`hps_sdk::ml`).
//!
//! Backed by `WasmtimeAdapter`'s associative integer SIMD host syscalls (`host_matmul_i8_acc32`,
//! `host_requant_relu_i8`, `host_matmul_q32`, `host_gf256_matmul`) on `wasm32`, and byte-identical
//! `slx_crypto::host_kernels` during native `cargo test`.

pub const MAX_MAT_DIM_I8: usize = 256;
pub const MAX_MAT_DIM_Q32: usize = 128;
pub const MAX_VEC_ELEMS: usize = 65_536;

/// Linear affine requantize (no activation clamp before scaling).
pub const ACT_NONE: u8 = 0;
/// Apply `x = max(x, 0)` on `i32` accumulator prior to scaling.
pub const ACT_RELU: u8 = 1;
/// Clamp output `i8` to `[max(zero_point, 0), 127]`.
pub const ACT_CLAMP_POS_OUT: u8 = 2;

pub const ERR_ML_INVALID_DIMS: i32 = -110;
pub const ERR_ML_HOST_FAILED: i32 = -111;

#[cfg(target_arch = "wasm32")]
mod sys {
    #[link(wasm_import_module = "env")]
    extern "C" {
        pub fn host_matmul_i8_acc32(
            a_ptr: i32,
            b_ptr: i32,
            bias_ptr: i32,
            m: i32,
            k: i32,
            n: i32,
            out_i32_ptr: i32,
        ) -> i32;

        pub fn host_requant_relu_i8(
            in_i32_ptr: i32,
            len: i32,
            mult: i32,
            shift: i32,
            zero_point: i32,
            flags: i32,
            out_i8_ptr: i32,
        ) -> i32;

        pub fn host_matmul_q32(
            a_i64_ptr: i32,
            b_i64_ptr: i32,
            m: i32,
            k: i32,
            n: i32,
            frac_bits: i32,
            out_i64_ptr: i32,
        ) -> i32;

        pub fn host_gf256_matmul(
            a_ptr: i32,
            b_ptr: i32,
            m: i32,
            k: i32,
            n: i32,
            out_ptr: i32,
        ) -> i32;
    }
}

/// Exact quantized `int8 × int8 + bias -> int32` matrix multiply (`C[m×n] = A[m×k] * B[k×n] + bias[n]`).
pub fn matmul_i8_acc32(
    a: &[i8],
    b: &[i8],
    bias: Option<&[i32]>,
    m: usize,
    k: usize,
    n: usize,
    out: &mut [i32],
) -> Result<(), i32> {
    if m == 0
        || k == 0
        || n == 0
        || m > MAX_MAT_DIM_I8
        || k > MAX_MAT_DIM_I8
        || n > MAX_MAT_DIM_I8
        || a.len() != m * k
        || b.len() != k * n
        || out.len() != m * n
    {
        return Err(ERR_ML_INVALID_DIMS);
    }
    if let Some(bi) = bias {
        if bi.len() != n {
            return Err(ERR_ML_INVALID_DIMS);
        }
    }
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let bias_ptr = match bias {
            Some(bi) => bi.as_ptr() as i32,
            None => -1,
        };
        let rc = sys::host_matmul_i8_acc32(
            a.as_ptr() as i32,
            b.as_ptr() as i32,
            bias_ptr,
            m as i32,
            k as i32,
            n as i32,
            out.as_mut_ptr() as i32,
        );
        if rc == 1 {
            Ok(())
        } else {
            Err(ERR_ML_HOST_FAILED)
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        slx_crypto::host_kernels::matmul_i8_acc32(a, b, bias, m, k, n, out)
            .map_err(|_| ERR_ML_INVALID_DIMS)
    }
}

/// Fused activation (`ACT_NONE` / `ACT_RELU`) + fixed-point `i32 -> i8` requantization:
/// `out[i] = clamp(((relu(inp[i]) * mult + round) >> shift) + zero_point, -128, 127)`.
pub fn requant_relu_i8(
    inp: &[i32],
    mult: i32,
    shift: u8,
    zero_point: i8,
    flags: u8,
    out: &mut [i8],
) -> Result<(), i32> {
    if inp.is_empty() || inp.len() > MAX_VEC_ELEMS || inp.len() != out.len() || mult < 0 || shift > 30 {
        return Err(ERR_ML_INVALID_DIMS);
    }
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let rc = sys::host_requant_relu_i8(
            inp.as_ptr() as i32,
            inp.len() as i32,
            mult,
            shift as i32,
            zero_point as i32,
            flags as i32,
            out.as_mut_ptr() as i32,
        );
        if rc == 1 {
            Ok(())
        } else {
            Err(ERR_ML_HOST_FAILED)
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        slx_crypto::host_kernels::requant_relu_i8(inp, mult, shift, zero_point, flags, out)
            .map_err(|_| ERR_ML_INVALID_DIMS)
    }
}

/// Single-call quantized `int8` Dense + `ReLU` hidden layer:
/// `out[m×n] = requant_relu(inp[m×k] * weights[k×n] + bias[n])`.
#[allow(clippy::too_many_arguments)]
pub fn dense_i8_relu(
    inp: &[i8],
    weights: &[i8],
    bias: &[i32],
    m: usize,
    k: usize,
    n: usize,
    mult: i32,
    shift: u8,
    zero_point: i8,
    scratch_acc: &mut [i32],
    out: &mut [i8],
) -> Result<(), i32> {
    let total = m.saturating_mul(n);
    if scratch_acc.len() < total || out.len() < total {
        return Err(ERR_ML_INVALID_DIMS);
    }
    matmul_i8_acc32(inp, weights, Some(bias), m, k, n, &mut scratch_acc[..total])?;
    requant_relu_i8(
        &scratch_acc[..total],
        mult,
        shift,
        zero_point,
        ACT_RELU,
        &mut out[..total],
    )
}

/// 1D Temporal Convolution (`im2col` + `matmul_i8_acc32` + `requant_relu_i8`) over a sequence
/// `[seq_len × in_ch]` with kernel `[kernel_w × in_ch × out_ch]`, producing `[(seq_len - kernel_w + 1) × out_ch]`.
#[allow(clippy::too_many_arguments)]
pub fn conv1d_valid_i8_relu(
    seq: &[i8],
    seq_len: usize,
    in_ch: usize,
    kernel_w: usize,
    out_ch: usize,
    weights: &[i8],
    bias: &[i32],
    mult: i32,
    shift: u8,
    zero_point: i8,
    im2col_buf: &mut [i8],
    scratch_acc: &mut [i32],
    out: &mut [i8],
) -> Result<usize, i32> {
    if kernel_w == 0 || seq_len < kernel_w || in_ch == 0 || out_ch == 0 {
        return Err(ERR_ML_INVALID_DIMS);
    }
    let out_steps = seq_len - kernel_w + 1;
    let patch_dim = kernel_w.saturating_mul(in_ch);
    if seq.len() < seq_len.saturating_mul(in_ch)
        || weights.len() != patch_dim.saturating_mul(out_ch)
        || im2col_buf.len() < out_steps.saturating_mul(patch_dim)
    {
        return Err(ERR_ML_INVALID_DIMS);
    }
    for step in 0..out_steps {
        let src_off = step * in_ch;
        let dst_off = step * patch_dim;
        im2col_buf[dst_off..dst_off + patch_dim]
            .copy_from_slice(&seq[src_off..src_off + patch_dim]);
    }
    dense_i8_relu(
        &im2col_buf[..out_steps * patch_dim],
        weights,
        bias,
        out_steps,
        patch_dim,
        out_ch,
        mult,
        shift,
        zero_point,
        scratch_acc,
        out,
    )?;
    Ok(out_steps)
}

/// High-precision fixed-point `i64 × i64 -> i128 >> frac_bits` matrix multiply (`1 <= m, k, n <= 128`).
pub fn matmul_q32(
    a: &[i64],
    b: &[i64],
    m: usize,
    k: usize,
    n: usize,
    frac_bits: u8,
    out: &mut [i64],
) -> Result<(), i32> {
    if m == 0
        || k == 0
        || n == 0
        || m > MAX_MAT_DIM_Q32
        || k > MAX_MAT_DIM_Q32
        || n > MAX_MAT_DIM_Q32
        || frac_bits > 48
        || a.len() != m * k
        || b.len() != k * n
        || out.len() != m * n
    {
        return Err(ERR_ML_INVALID_DIMS);
    }
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let rc = sys::host_matmul_q32(
            a.as_ptr() as i32,
            b.as_ptr() as i32,
            m as i32,
            k as i32,
            n as i32,
            frac_bits as i32,
            out.as_mut_ptr() as i32,
        );
        if rc == 1 {
            Ok(())
        } else {
            Err(ERR_ML_HOST_FAILED)
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        slx_crypto::host_kernels::matmul_q32(a, b, m, k, n, frac_bits, out)
            .map_err(|_| ERR_ML_INVALID_DIMS)
    }
}

/// Galois Field `GF(2^8)` (`0x11b`) matrix multiplication (`C = A ⊗ B`).
pub fn gf256_matmul(
    a: &[u8],
    b: &[u8],
    m: usize,
    k: usize,
    n: usize,
    out: &mut [u8],
) -> Result<(), i32> {
    if m == 0
        || k == 0
        || n == 0
        || m > MAX_MAT_DIM_I8
        || k > MAX_MAT_DIM_I8
        || n > MAX_MAT_DIM_I8
        || a.len() != m * k
        || b.len() != k * n
        || out.len() != m * n
    {
        return Err(ERR_ML_INVALID_DIMS);
    }
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let rc = sys::host_gf256_matmul(
            a.as_ptr() as i32,
            b.as_ptr() as i32,
            m as i32,
            k as i32,
            n as i32,
            out.as_mut_ptr() as i32,
        );
        if rc == 1 {
            Ok(())
        } else {
            Err(ERR_ML_HOST_FAILED)
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        slx_crypto::host_kernels::gf256_matmul(a, b, m, k, n, out)
            .map_err(|_| ERR_ML_INVALID_DIMS)
    }
}
