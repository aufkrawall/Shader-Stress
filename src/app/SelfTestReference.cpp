// SelfTestReference.cpp - --self-test units comparing the synthetic kernels with
// a portable build of the same source (SynthKernel.inc): plain doubles in an
// array instead of a SIMD register, std::fma instead of the fused instructions.
// It needs no SIMD support, so any computer can check the built-in reference
// values of instruction sets it does not have (AVX-512, NEON).
#include "workloads/Workloads.h"
#include <cmath>
#include <string>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

#if defined(__clang__)
#pragma clang fp contract(off)
#endif

namespace {
template <int W> struct Vec {
  double v[W];
};
template <int W> Vec<W> Load(const double *p) {
  Vec<W> r;
  for (int i = 0; i < W; ++i) r.v[i] = p[i];
  return r;
}
template <int W> void Store(double *p, const Vec<W> &a) {
  for (int i = 0; i < W; ++i) p[i] = a.v[i];
}
template <int W> Vec<W> Set1(double x) {
  Vec<W> r;
  for (double &d : r.v) d = x;
  return r;
}
template <int W, class F> Vec<W> Each(const Vec<W> &a, const Vec<W> &b, F f) {
  Vec<W> r;
  for (int i = 0; i < W; ++i) r.v[i] = f(a.v[i], b.v[i]);
  return r;
}
template <int W> Vec<W> Mul(const Vec<W> &a, const Vec<W> &b) { return Each(a, b, [](double x, double y) { return x * y; }); }
template <int W> Vec<W> Add(const Vec<W> &a, const Vec<W> &b) { return Each(a, b, [](double x, double y) { return x + y; }); }
template <int W> Vec<W> Sub(const Vec<W> &a, const Vec<W> &b) { return Each(a, b, [](double x, double y) { return x - y; }); }
template <int W> Vec<W> Fma(const Vec<W> &a, const Vec<W> &b, const Vec<W> &c, double sign) {
  Vec<W> r;
  for (int i = 0; i < W; ++i) r.v[i] = std::fma(sign * a.v[i], b.v[i], c.v[i]);
  return r;
}

#define SK_VEC Vec<SK_W>
#define SK_LOAD(p) Load<SK_W>(p)
#define SK_STORE(p, v) Store<SK_W>((p), (v))
#define SK_SET1(x) Set1<SK_W>(x)
#define SK_MUL(a, b) Mul((a), (b))
#define SK_ADD(a, b) Add((a), (b))
#define SK_SUB(a, b) Sub((a), (b))
#define SK_FMADD(a, b, c) Fma((a), (b), (c), 1.0)
#define SK_FNMADD(a, b, c) Fma((a), (b), (c), -1.0)

NOINLINE uint64_t ReferenceNeon(uint64_t seed, int complexity) {
  KernelDiag *const diag = nullptr;
#define SK_W 2
#define SK_BLOCKS SYNTH_BLOCKS_SSE2
#include "../workloads/SynthKernel.inc"
#undef SK_W
#undef SK_BLOCKS
}

[[maybe_unused]] NOINLINE uint64_t ReferenceAvx2(uint64_t seed, int complexity) {
  KernelDiag *const diag = nullptr;
#define SK_W 4
#define SK_BLOCKS SYNTH_BLOCKS_AVX2
#include "../workloads/SynthKernel.inc"
#undef SK_W
#undef SK_BLOCKS
}

NOINLINE uint64_t ReferenceAvx512(uint64_t seed, int complexity) {
  KernelDiag *const diag = nullptr;
#define SK_W 8
#define SK_BLOCKS SYNTH_BLOCKS_AVX512
#include "../workloads/SynthKernel.inc"
#undef SK_W
#undef SK_BLOCKS
}
} // namespace

void RunReferenceSelfTests(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, uint64_t got, uint64_t want) {
    check(ok && got == want, name, "got " + ToNarrow(FmtHex64(got)) + ", expected " + ToNarrow(FmtHex64(want)));
  };
#if defined(__x86_64__) || defined(_M_X64)
  if (g_Cpu.hasAVX2 && g_Cpu.hasFMA)
    Check(true, "reference: the AVX2 kernel matches its portable build", SynthKernelAVX2(42, 30, nullptr), ReferenceAvx2(42, 30));
  if (g_Cpu.hasAVX512F)
    Check(true, "reference: the AVX-512 kernel matches its portable build", SynthKernelAVX512(42, 30, nullptr),
          ReferenceAvx512(42, 30));
#elif defined(__aarch64__) || defined(_M_ARM64)
  Check(true, "reference: the NEON kernel matches its portable build", SynthKernel128(42, 30, nullptr), ReferenceNeon(42, 30));
#endif
  if constexpr (!DEFAULT_SYNTH_KERNELS) return; // tuning builds have no built-in values
  // Regression: these instruction sets had no built-in value, so a CPU that was
  // wrong at program start set its own wrong reference.
  Check(true, "reference: built-in AVX-512 value", ReferenceAvx512(42, VERIFY_COMPLEXITY), GOLDEN_AVX512);
  Check(true, "reference: built-in NEON value", ReferenceNeon(42, VERIFY_COMPLEXITY), GOLDEN_NEON);
}
