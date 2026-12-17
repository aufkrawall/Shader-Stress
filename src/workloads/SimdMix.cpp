// SimdMix.cpp - Mixed SIMD kernel (AVX2): what the power kernels leave out.
//
// The synthetic kernels run double-precision FMA. Game and engine code runs
// single-precision vectors together with integer SIMD: shuffles, blends,
// compares, packing, variable shifts, 16/32-bit multiplies, conversions,
// divides and square roots. Those use other ports, other bypass paths and
// other critical paths than FMA, so this kernel keeps all of them busy.
//
// Every operation is exact by definition (integer, or one IEEE operation; no
// rcp/rsqrt estimates, which differ between vendors), so results are identical
// on every CPU and compiler. Errors survive to the checksum: the float vectors
// are only rotated, permuted and sign-flipped (norm-preserving), integer vectors
// change only by reversible steps, and the results of the lossy operations
// (divide, square root, conversion, compare) are folded into the integers. Only
// an error in the last bits of one float can be rounded away.
#include "workloads/Workloads.h"
#include <cmath>
#include <cstring>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#if defined(_MSC_VER) && !defined(__clang__)
#define TARGET_MIX __declspec(noinline)
#else
#define TARGET_MIX __attribute__((target("avx2,fma,popcnt"), hot, noinline))
#endif

namespace {
constexpr size_t kBlocks = SYNTH_BUF_DOUBLES / 32; // 128 B of floats + 128 B of integers each
static_assert((kBlocks & (kBlocks - 1)) == 0 || SYNTH_BUF_KIB != 512, "default block count is a power of two");

void Fill(float *f, uint64_t *q, uint64_t seed) {
  uint64_t x = Mix64(seed ^ 0x53494D444D4958ull) | 1u;
  auto next = [&x] {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    return x * 0x2545F4914F6CDD1Dull;
  };
  for (size_t i = 0; i < kBlocks * 32; i += 2) { // 24-bit integers convert exactly: [-1, 1)
    const uint64_t r = next();
    f[i] = (float)((int32_t)(uint32_t)r >> 8) * 0x1.0p-23f;
    f[i + 1] = (float)((int32_t)(uint32_t)(r >> 32) >> 8) * 0x1.0p-23f;
  }
  for (size_t i = 0; i < kBlocks * 16; ++i) q[i] = next();
}

void FinishDiag(const float *f, KernelDiag *diag, double &energy) {
  energy = 0;
  diag->maxAbs = 0;
  diag->nonFinite = 0;
  for (size_t i = 0; i < kBlocks * 32; ++i) {
    const double v = f[i];
    if (!std::isfinite(v)) ++diag->nonFinite;
    else diag->maxAbs = std::max(diag->maxAbs, std::fabs(v));
    energy += v * v;
  }
}
} // namespace

TARGET_MIX
uint64_t SimdMixKernel(uint64_t seed, int complexity, KernelDiag *diag) {
#if defined(__clang__)
#pragma clang fp contract(off)
#endif
  double *const buf = GetSynthBuffer();
  float *const fl = reinterpret_cast<float *>(buf);
  uint64_t *const in = reinterpret_cast<uint64_t *>(buf + kBlocks * 16);
  Fill(fl, in, seed);
  if (diag) FinishDiag(fl, diag, diag->energyIn);

  // Two rotation angles (cos, sin), as in a skinning or FFT step.
  const __m256 c1 = _mm256_set1_ps(0.79370052598409974f), s1 = _mm256_set1_ps(0.60830870045772260f);
  const __m256 c2 = _mm256_set1_ps(0.31622776601683794f), s2 = _mm256_set1_ps(0.94868329805051377f);
  const __m256 one = _mm256_set1_ps(1.0f), scale = _mm256_set1_ps(1048576.0f);
  const __m256i sign = _mm256_set1_epi32((int)0x80000000u);
  const __m256i lanes = _mm256_setr_epi32(3, 6, 1, 4, 7, 2, 5, 0);
  const __m256i bytes = _mm256_setr_epi8(7, 2, 13, 8, 3, 14, 9, 4, 15, 10, 5, 0, 11, 6, 1, 12,
                                         9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11, 0, 5, 10, 15, 4);
  const __m256i odd = _mm256_set1_epi32((int)0x9E3779B1u);
  const __m256i rotl = _mm256_setr_epi32(3, 7, 11, 13, 17, 19, 23, 29);
  const __m256i rotr = _mm256_sub_epi32(_mm256_set1_epi32(32), rotl);

  const uint64_t budget =
      (uint64_t)std::clamp(complexity, 1, MAX_JOB_COMPLEXITY) * (uint64_t)SIMD_MIX_BLOCKS;
  uint64_t g = Mix64(seed ^ 0x0F1E2D3C), h = Mix64(seed ^ 0x4B5A6978), blocks = 0, pass = 0;
  bool aborted = false;
  while (blocks < budget) {
    if (StopRequested()) [[unlikely]] {
      aborted = true;
      break;
    }
    if (diag && diag->flipXor && pass == diag->flipPass) [[unlikely]] {
      uint64_t word;
      std::memcpy(&word, &buf[diag->flipWord], 8);
      word ^= diag->flipXor;
      std::memcpy(&buf[diag->flipWord], &word, 8);
    }
    // The integer side walks the buffer in another order than the float side.
    size_t at = (size_t)(pass * 577) % kBlocks;
    ++pass;
    for (size_t b = 0; b < kBlocks; ++b) {
      float *const f = fl + b * 32;
      __m256i *const q = reinterpret_cast<__m256i *>(in + at * 16);
      at += 5;
      if (at >= kBlocks) at -= kBlocks;
      __m256 x0 = _mm256_load_ps(f), x1 = _mm256_load_ps(f + 8);
      __m256 x2 = _mm256_load_ps(f + 16), x3 = _mm256_load_ps(f + 24);
      __m256i i0 = _mm256_load_si256(q), i1 = _mm256_load_si256(q + 1);
      __m256i i2 = _mm256_load_si256(q + 2), i3 = _mm256_load_si256(q + 3);

      // Float: four rotations in two layers, then a lane permutation.
      __m256 a = _mm256_fmadd_ps(c1, x0, _mm256_mul_ps(s1, x1));
      __m256 d = _mm256_fnmadd_ps(s1, x0, _mm256_mul_ps(c1, x1));
      __m256 e = _mm256_fmadd_ps(c1, x2, _mm256_mul_ps(s1, x3));
      __m256 k = _mm256_fnmadd_ps(s1, x2, _mm256_mul_ps(c1, x3));
      x0 = _mm256_fmadd_ps(c2, a, _mm256_mul_ps(s2, e));
      x2 = _mm256_fnmadd_ps(s2, a, _mm256_mul_ps(c2, e));
      x1 = _mm256_fmadd_ps(c2, d, _mm256_mul_ps(s2, k));
      x3 = _mm256_fnmadd_ps(s2, d, _mm256_mul_ps(c2, k));
      // Normalization, conversion and selection; results enter the integers.
      const __m256 r = _mm256_div_ps(x0, _mm256_sqrt_ps(_mm256_fmadd_ps(x1, x1, one)));
      const __m256i t = _mm256_cvttps_epi32(_mm256_mul_ps(x2, scale));
      const __m256 w = _mm256_sub_ps(_mm256_max_ps(x2, x3), _mm256_cvtepi32_ps(t));
      const __m256i sel = _mm256_castps_si256(
          _mm256_blendv_ps(_mm256_castsi256_ps(t), w, _mm256_cmp_ps(x2, x3, _CMP_LT_OQ)));
      x1 = _mm256_permutevar8x32_ps(x1, lanes);
      x2 = _mm256_permute2f128_ps(x2, x2, 1);

      // Integer: each step changes one vector by a function of the others or
      // permutes / multiplies it reversibly.
      i0 = _mm256_add_epi32(i0, _mm256_castps_si256(r));
      i1 = _mm256_xor_si256(i1, sel);
      i2 = _mm256_shuffle_epi8(i2, bytes);
      i3 = _mm256_add_epi64(i3, _mm256_mul_epu32(i0, i1));
      i0 = _mm256_mullo_epi32(i0, odd);
      i1 = _mm256_add_epi32(i1, _mm256_madd_epi16(i2, i3));
      i2 = _mm256_xor_si256(i2, _mm256_or_si256(_mm256_sllv_epi32(i3, rotl), _mm256_srlv_epi32(i3, rotr)));
      i3 = _mm256_add_epi8(i3, _mm256_alignr_epi8(i0, i1, 5));
      const uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpgt_epi8(i2, i3));
      i0 = _mm256_xor_si256(i0, _mm256_packus_epi16(i1, i3));
      const __m256i lo = _mm256_unpacklo_epi16(i1, i2), hi = _mm256_unpackhi_epi16(i1, i2);
      i1 = _mm256_permute4x64_epi64(lo, 0x4E);
      i2 = hi;
      // Integer bits flip float signs: both sides depend on each other.
      x3 = _mm256_xor_ps(x3, _mm256_castsi256_ps(_mm256_and_si256(i0, sign)));
      g = Rotl64(g ^ mask, 13) * 0x9E3779B97F4A7C15ull;
      h += (uint64_t)_mm_popcnt_u32(mask) + (g >> 41);

      _mm256_store_ps(f, x0);
      _mm256_store_ps(f + 8, x1);
      _mm256_store_ps(f + 16, x2);
      _mm256_store_ps(f + 24, x3);
      _mm256_store_si256(q, i0);
      _mm256_store_si256(q + 1, i1);
      _mm256_store_si256(q + 2, i2);
      _mm256_store_si256(q + 3, i3);
    }
    blocks += kBlocks;
  }
  if (diag) {
    diag->blocks = blocks;
    diag->aborted = aborted;
    FinishDiag(fl, diag, diag->energyOut);
  }
  const uint64_t lanesOut[8] = {g, h, pass, blocks, g ^ h, seed, 0, 0};
  return SynthChecksum(buf, SYNTH_BUF_DOUBLES, lanesOut);
}
#else
// Selected on AVX2 CPUs only (NormalizeWorkloadSelection).
uint64_t SimdMixKernel(uint64_t seed, int complexity, KernelDiag *diag) {
  return SynthKernel128(seed, complexity, diag);
}
#endif
