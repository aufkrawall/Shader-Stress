// RamPatterns.cpp - RAM tester pattern kernels (pure functions, unit tested by
// --self-test): fills in both directions with normal or streaming stores,
// block verify with transient attribution, interleaved dependent random
// reads, the random-order inversion and the write-then-immediate-read burst.
#include "engine/AuxStress.h"

#if defined(__x86_64__) || defined(_M_X64)
#define SS_RAM_STREAM_STORES 1
#else
#define SS_RAM_STREAM_STORES 0
#endif

namespace {
// Non-temporal store of one word (x64: movnti, bypasses the cache and goes
// to DRAM as a full-line write); a normal store elsewhere.
inline void StreamStore(uint64_t *p, uint64_t v) {
#if SS_RAM_STREAM_STORES
  _mm_stream_si64(reinterpret_cast<long long *>(p), (long long)v);
#else
  *p = v;
#endif
}
// Orders streaming stores before the following loads.
inline void StreamFence() {
#if SS_RAM_STREAM_STORES
  _mm_sfence();
#endif
}
// Writes the lines of p[0..n) back and drops them from every cache level, so
// the next load reads the memory itself (x64; no portable user-mode equivalent
// is used elsewhere). Cold path: only after a mismatch.
void EvictFromCaches(const uint64_t *p, size_t n) {
#if SS_RAM_STREAM_STORES
  const char *const end = reinterpret_cast<const char *>(p + n);
  for (const char *c = reinterpret_cast<const char *>(p); c < end; c += 64) _mm_clflush(c);
  if (n) _mm_clflush(end - 1); // p need not be line-aligned
  _mm_mfence();
#else
  (void)p;
  (void)n;
#endif
}

struct ErrorSink {
  PatternError *records;
  size_t maxRecords;
  size_t *recorded;
  size_t bad = 0;
  void Add(const PatternError &e) {
    if (records && recorded && *recorded < maxRecords) records[(*recorded)++] = e;
    ++bad;
  }
};

// Re-reads p[0..n) after a first read that differed from the pattern by
// `firstDiff` (0 = matched). Every word wrong now is one error; bits seen only
// by the first read are a separate transient error at the same word.
NOINLINE void ClassifyMismatch(const uint64_t *p, size_t n, uint64_t base, uint64_t seed,
                               uint64_t invert, const uint64_t *firstDiff, ErrorSink &sink) {
  // Compiler barrier: the words must be loaded again instead of reusing the
  // values of the first read.
  std::atomic_signal_fence(std::memory_order_seq_cst);
  EvictFromCaches(p, n);
  for (size_t i = 0; i < n; ++i) {
    const uint64_t exp = PatternWord(base + i, seed) ^ invert;
    const uint64_t got = p[i];
    if (got != exp) sink.Add(PatternError{base + i, exp, got, false});
    if (const uint64_t once = firstDiff[i] & ~(got ^ exp))
      sink.Add(PatternError{base + i, exp, exp ^ firstDiff[i], true, once});
  }
}
} // namespace

bool RamHasStreamingStores() { return SS_RAM_STREAM_STORES != 0; }

void FillPattern(uint64_t *p, size_t n, uint64_t base, uint64_t seed, uint64_t invert) {
  for (size_t i = 0; i < n; ++i)
    p[i] = PatternWord(base + i, seed) ^ invert;
}

void FillPatternMode(uint64_t *p, size_t n, uint64_t base, uint64_t seed, uint64_t invert,
                     RamFill mode) {
  if (mode == RamFill::Ascending) {
    FillPattern(p, n, base, seed, invert);
    return;
  }
  // Descending addresses with streaming stores: the opposite row order and a
  // write path that skips the cache hierarchy.
  for (size_t i = n; i-- > 0;)
    StreamStore(p + i, PatternWord(base + i, seed) ^ invert);
  StreamFence();
}

size_t VerifyPattern(const uint64_t *p, size_t n, uint64_t base, uint64_t seed,
                     uint64_t invert, PatternError *records, size_t maxRecords,
                     size_t *recorded, const uint64_t *rescan) {
  if (!rescan) rescan = p;
  ErrorSink sink{records, maxRecords, recorded};
  // First-read differences of one block. Written unconditionally: a plain
  // load/compare/store loop vectorizes (AVX2: ~26 GiB/s per core on a 5700X;
  // a per-line branch with an index list ran at ~11 GiB/s).
  alignas(64) uint64_t diff[RAM_VERIFY_BLOCK_WORDS];
  for (size_t b = 0; b < n; b += RAM_VERIFY_BLOCK_WORDS) {
    const size_t len = std::min(n - b, RAM_VERIFY_BLOCK_WORDS);
    uint64_t any = 0;
    for (size_t i = 0; i < len; ++i) {
      diff[i] = p[b + i] ^ (PatternWord(base + b + i, seed) ^ invert);
      any |= diff[i];
    }
    if (any) [[unlikely]]
      ClassifyMismatch(rescan + b, len, base + b, seed, invert, diff, sink);
  }
  return sink.bad;
}

size_t RandomVerify(const uint64_t *p, size_t n, uint64_t base, uint64_t seed,
                    uint64_t invert, uint64_t steps, uint64_t walkSeed,
                    PatternError *records, size_t maxRecords, size_t *recorded,
                    const uint64_t *rescan) {
  if (n == 0) return 0;
  if (!rescan) rescan = p;
  ErrorSink sink{records, maxRecords, recorded};
  uint64_t x[RAM_RANDOM_CHAINS];
  for (int c = 0; c < RAM_RANDOM_CHAINS; ++c)
    x[c] = Mix64(walkSeed + (uint64_t)c * GOLDEN_RATIO) | 1u;
  auto step = [&](int c) {
    size_t idx = (size_t)MulHi64(x[c], n);
    uint64_t got = p[idx];
    uint64_t exp = PatternWord(base + idx, seed) ^ invert;
    if (got != exp) [[unlikely]] {
      const uint64_t diff = got ^ exp;
      ClassifyMismatch(rescan + idx, 1, base + idx, seed, invert, &diff, sink);
    }
    // Next address of this chain depends on the loaded value -> serialized
    // DRAM accesses per chain; the chains overlap each other.
    x[c] = Mix64(x[c] ^ got);
  };
  uint64_t s = 0;
  for (; s + RAM_RANDOM_CHAINS <= steps; s += RAM_RANDOM_CHAINS)
    for (int c = 0; c < RAM_RANDOM_CHAINS; ++c) step(c);
  for (int c = 0; s < steps; ++s, ++c) step(c);
  return sink.bad;
}

// 16 chains read ~11x faster than one (5700X: 133 vs 12 M reads/s); 8x the old
// single-chain read count keeps the random phase at roughly a quarter of a pass.
uint64_t RamRandomStepsFor(uint64_t words) { return std::max<uint64_t>(words / 32, 4096); }

uint64_t RamCoprimeStep(uint64_t lines) {
  if (lines <= 2) return 1;
  // ~0.618 x lines: consecutive visits land far apart (other rows / banks),
  // and a stride beyond the page never trains the hardware prefetchers.
  uint64_t step = std::max<uint64_t>(1, MulHi64(lines, GOLDEN_RATIO));
  auto gcd = [](uint64_t a, uint64_t b) {
    while (b) {
      const uint64_t t = a % b;
      a = b;
      b = t;
    }
    return a;
  };
  while (gcd(step, lines) != 1) ++step; // terminates: step = lines - 1 is coprime
  return step;
}

size_t InvertLinesRandomOrder(uint64_t *p, uint64_t lines, uint64_t base, uint64_t seed,
                              uint64_t invert, uint64_t step, uint64_t *pos, uint64_t count,
                              PatternError *records, size_t maxRecords, size_t *recorded) {
  if (lines == 0) return 0;
  ErrorSink sink{records, maxRecords, recorded};
  uint64_t at = *pos % lines;
  auto next = [lines, step](uint64_t index) {
    index += step;
    return index >= lines ? index - lines : index;
  };
  constexpr uint64_t lookahead = RAM_INVERT_LOOKAHEAD;
  uint64_t future = at;
  for (uint64_t i = 0; i < std::min(count, lookahead); ++i) future = next(future);
  for (uint64_t k = 0; k < count; ++k) {
    // Fetch actual lines from the same inversion walk while earlier
    // read/verify/write operations are still in flight.
    if (count - k > lookahead) {
#if defined(__x86_64__) || defined(_M_X64)
      _mm_prefetch(reinterpret_cast<const char *>(p + future * RAM_LINE_WORDS), _MM_HINT_T0);
#elif defined(__clang__) || defined(__GNUC__)
      __builtin_prefetch(p + future * RAM_LINE_WORDS, 1, 3);
#endif
      future = next(future);
    }
    uint64_t *w = p + at * RAM_LINE_WORDS;
    const uint64_t first = base + at * RAM_LINE_WORDS;
    uint64_t diff[RAM_LINE_WORDS], any = 0;
    for (size_t j = 0; j < RAM_LINE_WORDS; ++j) {
      diff[j] = w[j] ^ (PatternWord(first + j, seed) ^ invert);
      any |= diff[j];
    }
    // Classified before the line is overwritten: afterwards the stored value
    // is gone and a transient read could not be told from a stored fault.
    if (any) [[unlikely]]
      ClassifyMismatch(w, RAM_LINE_WORDS, first, seed, invert, diff, sink);
    for (size_t j = 0; j < RAM_LINE_WORDS; ++j) // complement of what must be stored, not of what was read
      w[j] = ~(PatternWord(first + j, seed) ^ invert);
    at = next(at);
  }
  *pos = at;
  return sink.bad;
}

size_t BurstWriteVerify(uint64_t *p, size_t n, uint64_t base, uint64_t seed, uint64_t invert,
                        PatternError *records, size_t maxRecords, size_t *recorded) {
  size_t bad = 0;
  for (size_t b = 0; b < n; b += RAM_VERIFY_BLOCK_WORDS) {
    const size_t len = std::min(n - b, RAM_VERIFY_BLOCK_WORDS);
    for (size_t i = 0; i < len; ++i)
      StreamStore(p + b + i, PatternWord(base + b + i, seed) ^ invert);
    StreamFence(); // the read-back follows the writes to DRAM immediately
    bad += VerifyPattern(p + b, len, base + b, seed, invert, records, maxRecords, recorded);
  }
  return bad;
}

uint64_t RamEarlyVerifyGapBytes(uint64_t l3Bytes) {
  constexpr uint64_t kMiB = 1ull << 20;
  // Implausible sizes (a misreported cache) must not disable the early check.
  return (std::clamp<uint64_t>(l3Bytes, 32 * kMiB, 1024 * kMiB) + kMiB - 1) & ~(kMiB - 1);
}

int RamPassPhases(uint64_t pass, RamPhase out[kRamPhases]) {
  int n = 0;
  out[n++] = RamPhase::Fill;
  if (pass & 1) { // odd: data dwells while the random reads hit its neighbours
    out[n++] = RamPhase::Random;
    out[n++] = RamPhase::Verify;
  } else {
    out[n++] = RamPhase::Verify;
    out[n++] = RamPhase::Random;
  }
  out[n++] = RamPhase::Invert;
  out[n++] = RamPhase::Complement;
  if (RamHasStreamingStores()) out[n++] = RamPhase::Burst;
  return n;
}

RamFill RamFillFor(uint64_t pass) {
  return (pass & 1) ? RamFill::DescendingStream : RamFill::Ascending;
}

const wchar_t *RamPhaseName(RamPhase p) {
  switch (p) {
  case RamPhase::Fill: return L"fill";
  case RamPhase::Verify: return L"verify";
  case RamPhase::Random: return L"random";
  case RamPhase::Invert: return L"invert";
  case RamPhase::Complement: return L"complement";
  case RamPhase::Burst: return L"burst";
  }
  return L"?";
}
