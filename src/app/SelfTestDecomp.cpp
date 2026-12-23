// SelfTestDecomp.cpp - --self-test units for the decompression workload:
// canonical Huffman (length limit, 4-stream round trips, malformed headers),
// the LZH chunk codec (edge cases, history across chunks, corrupted and
// truncated blocks never read or write out of range: ASan-checked in the
// sanitizer build), the pinned dataset digest (identical on every compiler),
// fault attribution and one short verified job. Single-threaded, a few MiB.
#include "engine/Verification.h"
#include "workloads/Decompress.h"
#include "workloads/Workloads.h"
#include <bit>
#include <cstring>
#include <string>
#include <thread>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
// Pinned on 2026-11-15 (dataset seed 0x5EED): any change to the generator,
// the compressor or the block format changes these. Bump deliberately, and
// bump kBenchWorkloadRev only if the benchmark job mix itself changed.

std::string Hex(uint64_t v) {
  char b[24];
  snprintf(b, sizeof(b), "0x%016llx", (unsigned long long)v);
  return b;
}

bool HuffRoundtrip(const std::vector<uint8_t> &in) {
  std::vector<uint8_t> enc(HuffEncodeBound(in.size()));
  const size_t es = HuffEncode4(in.data(), in.size(), enc.data(), enc.size());
  if (es == 0) return false;
  std::vector<uint8_t> out(in.size() + 1, 0xA5);
  static HuffDecoder dec;
  const size_t used = HuffDecode4(enc.data(), es, out.data(), in.size(), dec);
  return used == es && out[in.size()] == 0xA5 &&
         (in.empty() || std::memcmp(out.data(), in.data(), in.size()) == 0);
}

void TestHuffman(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  // Fibonacci counts build a tree ~30 levels deep: the length limit and the
  // Kraft repair must keep a prefix code within kHuffMaxBits.
  uint32_t counts[256] = {};
  uint32_t a = 1, b = 1;
  for (int s = 0; s < 30; ++s) {
    counts[s * 7 + 3] = a;
    const uint32_t t = a + b;
    a = b;
    b = t;
  }
  uint8_t lengths[256];
  const int used = HuffCodeLengths(counts, lengths);
  uint64_t kraft = 0;
  int maxLen = 0;
  for (int s = 0; s < 256; ++s) {
    if (lengths[s]) kraft += (uint64_t)1 << (kHuffMaxBits - lengths[s]);
    maxLen = std::max<int>(maxLen, lengths[s]);
  }
  Check(used == 30 && maxLen == kHuffMaxBits && kraft <= ((uint64_t)1 << kHuffMaxBits),
        "huffman: length-limited code stays a prefix code",
        "max " + std::to_string(maxLen) + " kraft " + std::to_string(kraft));

  bool all = true;
  std::vector<uint8_t> fib;
  for (int s = 0; s < 30; ++s)
    for (uint32_t k = 0; k < std::min<uint32_t>(counts[s * 7 + 3], 4000); ++k) fib.push_back((uint8_t)(s * 7 + 3));
  all &= HuffRoundtrip(fib);
  for (size_t n : {0, 1, 2, 3, 4, 5, 7, 64, 1001}) {
    std::vector<uint8_t> d(n);
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)(i * 37 + (i >> 3));
    all &= HuffRoundtrip(d);
  }
  all &= HuffRoundtrip(std::vector<uint8_t>(5000, 'x')); // one symbol
  std::vector<uint8_t> uniform(256 * 40), skewed(70000);
  for (size_t i = 0; i < uniform.size(); ++i) uniform[i] = (uint8_t)i;
  uint64_t x = 7;
  for (auto &v : skewed) { // geometric-ish: a few dominant symbols, long tail
    x = Mix64(x);
    v = (uint8_t)(std::countr_zero(x | (1ull << 40)) * 6 + (x >> 61));
  }
  all &= HuffRoundtrip(uniform);
  all &= HuffRoundtrip(skewed);
  Check(all, "huffman: 4-stream round trips (empty, tiny, one symbol, uniform, skewed, deep tree)");

  // Malformed headers and streams are rejected without out-of-range access.
  std::vector<uint8_t> enc(HuffEncodeBound(skewed.size()));
  const size_t es = HuffEncode4(skewed.data(), skewed.size(), enc.data(), enc.size());
  std::vector<uint8_t> out(skewed.size());
  static HuffDecoder dec;
  int rejected = 0;
  auto rejects = [&](std::vector<uint8_t> bad, size_t len) {
    rejected += HuffDecode4(bad.data(), len, out.data(), out.size(), dec) == (size_t)-1;
  };
  std::vector<uint8_t> bad(enc.begin(), enc.begin() + (ptrdiff_t)es);
  bad[0] = 0xFF; // code length 15 > kHuffMaxBits
  rejects(bad, es);
  bad.assign(enc.begin(), enc.begin() + (ptrdiff_t)es);
  for (int i = 0; i < 128; ++i) bad[i] = 0x11; // 256 codes of length 1: oversubscribed
  rejects(bad, es);
  bad.assign(enc.begin(), enc.begin() + (ptrdiff_t)es);
  bad[128 + 3] = 0x7F; // stream size beyond the block
  rejects(bad, es);
  bad.assign(enc.begin(), enc.begin() + (ptrdiff_t)es);
  rejects(bad, es - 1);              // truncated: last stream short
  rejects(bad, kHuffHeaderBytes - 1); // truncated header
  bad.assign(kHuffHeaderBytes, 0);   // no codes but symbols wanted
  rejects(bad, bad.size());
  Check(rejected == 6, "huffman: malformed headers / truncated streams rejected",
        std::to_string(rejected) + "/6");
}

struct LzhRun {
  bool ok = false;
  size_t compressed = 0;
  LzhStats stats;
};

// Compresses d in `chunk`-sized blocks sharing one match table (later blocks
// reference earlier ones), decodes them in order and compares.
LzhRun LzhRoundtrip(const std::vector<uint8_t> &d, size_t chunk) {
  LzhRun r;
  r.ok = true;
  std::vector<uint32_t> table((size_t)1 << LZH_HASH_BITS, 0xFFFFFFFFu);
  std::vector<uint8_t> out(d.size() + LZH_OUT_SLACK, 0xCD);
  LzhScratch sc;
  size_t start = 0;
  do {
    const size_t len = std::min(chunk, d.size() - start);
    std::vector<uint8_t> c(LzhCompressBound(len));
    const size_t cs = LzhCompressChunk(d.data(), start, len, table.data(), c.data(), c.size(), &r.stats);
    r.ok &= cs != 0 && LzhDecompressChunk(c.data(), cs, out.data(), start, len, sc) == len;
    r.compressed += cs;
    start += len;
  } while (start < d.size());
  r.ok &= d.empty() || std::memcmp(out.data(), d.data(), d.size()) == 0;
  return r;
}

// One hand-built sequence: literals, then a match (ml 0 = last sequence).
struct Seq {
  size_t lit, off, ml;
};

// Encodes `seqs` as a block behind `history` bytes and decodes it into a buffer
// with exactly LZH_OUT_SLACK spare bytes (ASan) plus guard bytes; the expected
// output comes from a plain byte-by-byte copy. `dropLiterals` shortens the
// literal stream, which the decoder must reject.
bool DecodesSequences(const std::vector<Seq> &seqs, size_t history, size_t dropLiterals = 0) {
  std::vector<uint8_t> want(history), lits, toks, extra;
  uint64_t x = 5;
  for (auto &b : want) b = (uint8_t)((x = Mix64(x)) >> 56);
  auto putLength = [&](size_t len) {
    for (; len >= 255; len -= 255) extra.push_back(255);
    extra.push_back((uint8_t)len);
  };
  for (const Seq &s : seqs) {
    const size_t ml = s.ml ? s.ml - LZH_MIN_MATCH : 0;
    toks.push_back((uint8_t)(std::min<size_t>(s.lit, 15) << 4 | std::min<size_t>(ml, 15)));
    if (s.lit >= 15) putLength(s.lit - 15);
    for (size_t i = 0; i < s.lit; ++i) {
      lits.push_back((uint8_t)((x = Mix64(x)) >> 56));
      want.push_back(lits.back());
    }
    if (!s.ml) break;
    for (int k = 0; k < 3; ++k) extra.push_back((uint8_t)(s.off >> (8 * k)));
    if (ml >= 15) putLength(ml - 15);
    for (size_t i = 0; i < s.ml; ++i) want.push_back(want[want.size() - s.off]);
  }
  lits.resize(lits.size() - dropLiterals);
  const size_t n = want.size() - history;
  std::vector<uint8_t> block;
  for (size_t v : {n, toks.size(), lits.size(), extra.size()})
    for (int k = 0; k < 4; ++k) block.push_back((uint8_t)(v >> (8 * k)));
  for (const std::vector<uint8_t> *part : {&lits, &toks}) {
    std::vector<uint8_t> enc(HuffEncodeBound(part->size()));
    enc.resize(HuffEncode4(part->data(), part->size(), enc.data(), enc.size()));
    block.insert(block.end(), enc.begin(), enc.end());
  }
  block.insert(block.end(), extra.begin(), extra.end());

  constexpr size_t kGuard = 32;
  bool ok = true;
  for (size_t guard : {(size_t)0, kGuard}) {
    std::vector<uint8_t> out(want.size() + LZH_OUT_SLACK + guard, 0xCD);
    std::copy(want.begin(), want.begin() + (ptrdiff_t)history, out.begin());
    LzhScratch sc; // fresh: its literal buffer has no spare capacity either
    const size_t got = LzhDecompressChunk(block.data(), block.size(), out.data(), history, n, sc);
    ok &= dropLiterals ? got == (size_t)-1 : got == n && std::equal(want.begin(), want.end(), out.begin());
    for (size_t i = out.size() - guard; i < out.size(); ++i) ok &= out[i] == 0xCD;
  }
  return ok;
}

void TestLzhCopies(SelfCheckFn check) {
  // Every run length around the 16-byte step for literals and matches, with
  // each kind of offset; blocks end with a match or a run of literals exactly
  // at the end of the output, where the wide copies use the slack.
  std::string bad;
  int blocks = 0;
  for (size_t off : {1, 2, 7, 8, 15, 16, 17, 31, 33, 60})
    for (size_t len = 0; len <= 49; ++len)
      for (size_t tail : {(size_t)0, len}) {
        ++blocks;
        const std::vector<Seq> seqs = {{len, off, LZH_MIN_MATCH + len}, {49 - len, off, LZH_MIN_MATCH + len}, {tail, 0, 0}};
        if (!DecodesSequences(seqs, 64) && bad.empty())
          bad = "offset " + std::to_string(off) + " length " + std::to_string(len) + " tail " + std::to_string(tail);
      }
  for (size_t len : {269, 270, 271, 525, 526}) // continuation bytes 254, 255+0, 255+1
    if (!DecodesSequences({{len, 16, len + 4}, {len, 64, len + 4}, {0, 0, 0}}, 64) && bad.empty())
      bad = "length " + std::to_string(len);
  check(bad.empty(), "lzh: literal and match copies of every length around the 16-byte step",
        bad.empty() ? std::to_string(blocks) + " blocks" : bad);
  check(DecodesSequences({{0, 0, 0}}, 0) && DecodesSequences({{0, 0, 0}}, 64) &&
            DecodesSequences({{12, 8, 20}, {14, 0, 0}}, 64, 9) && DecodesSequences({{200, 0, 0}}, 0, 190),
        "lzh: empty blocks decode, missing literals are rejected, nothing written past the slack", "");
}

void TestLzh(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  bool edges = true;
  for (size_t n : {0, 1, 4, 11, 12, 13, 16, 64, 1000}) {
    std::vector<uint8_t> d(n);
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)(i * 7);
    edges &= LzhRoundtrip(d, n ? n : 1).ok;
  }
  edges &= LzhRoundtrip(std::vector<uint8_t>(100000, 0), 100000).ok; // overlapping offset-1 runs
  std::vector<uint8_t> rnd(65536);
  uint64_t x = 99;
  for (auto &b : rnd) b = (uint8_t)((x = Mix64(x)) >> 56);
  edges &= LzhRoundtrip(rnd, rnd.size()).ok;
  Check(edges, "lzh: edge cases (empty, tiny, runs, incompressible)");

  bool copyWidths = true;
  for (size_t period : {1, 7, 8, 15, 16, 17, 33}) {
    std::vector<uint8_t> periodic(551);
    for (size_t i = 0; i < periodic.size(); ++i) periodic[i] = (uint8_t)(i % period);
    const LzhRun copy = LzhRoundtrip(periodic, 163);
    copyWidths &= copy.ok && copy.stats.matchBytes > 400;
  }
  Check(copyWidths, "lzh: match copies around the 8- and 16-byte overlap boundaries");

  // Second block = copy of the first: every match reaches into the history.
  std::vector<uint8_t> twice(2 * 40000);
  for (size_t i = 0; i < 40000; ++i) twice[i] = twice[i + 40000] = (uint8_t)((x = Mix64(x)) >> 56);
  const LzhRun hist = LzhRoundtrip(twice, 40000);
  Check(hist.ok && hist.stats.farMatches > 0 && hist.compressed < 50000,
        "lzh: matches into earlier chunks decode with history",
        "far " + std::to_string(hist.stats.farMatches) + " bytes " + std::to_string(hist.compressed));

  // Corrupted / truncated blocks of a dataset chunk with history: decoding
  // must fail or mismatch, never touch memory out of range (ASan build).
  std::vector<uint8_t> data(kDecompDatasetBytes);
  GenerateDecompDataset(data.data(), 42);
  std::vector<uint32_t> table((size_t)1 << LZH_HASH_BITS, 0xFFFFFFFFu);
  std::vector<uint8_t> block(LzhCompressBound(kDecompChunkBytes));
  size_t cs = 0;
  constexpr int kChunk = 5;
  for (int c = 0; c <= kChunk; ++c)
    cs = LzhCompressChunk(data.data(), (size_t)c * kDecompChunkBytes, kDecompChunkBytes, table.data(),
                          block.data(), block.size());
  block.resize(cs);
  const size_t start = (size_t)kChunk * kDecompChunkBytes;
  const uint64_t want = HashBytes(data.data() + start, kDecompChunkBytes);
  std::vector<uint8_t> out(start + kDecompChunkBytes + LZH_OUT_SLACK);
  std::memcpy(out.data(), data.data(), start); // history in place
  LzhScratch sc;
  auto decodesRight = [&](const std::vector<uint8_t> &blk, size_t len) {
    return LzhDecompressChunk(blk.data(), len, out.data(), start, kDecompChunkBytes, sc) == kDecompChunkBytes &&
           HashBytes(out.data() + start, kDecompChunkBytes) == want;
  };
  const bool intact = decodesRight(block, block.size());
  size_t detected = 0;
  for (int t = 0; t < 200; ++t) {
    std::vector<uint8_t> bad = block;
    const uint64_t r = Mix64((uint64_t)t + 1);
    bad[(size_t)(r % bad.size())] ^= (uint8_t)(1u << ((r >> 32) % 8));
    detected += !decodesRight(bad, bad.size());
  }
  size_t truncated = 0;
  for (size_t cut : {cs / 2, cs - 1, (size_t)20, (size_t)3})
    truncated += !decodesRight(block, cut);
  Check(intact && detected >= 190 && truncated == 4, "lzh: corruption and truncation detected",
        std::to_string(detected) + "/200, truncated " + std::to_string(truncated) + "/4");
}

void TestDataset(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const DecompDatasetDigest d = DecompDatasetDigestFor(kDecompGoldenSeed);
  Check(d.compressedHash != 0, "decompress: every dataset chunk decodes back (history in place)");
  Check(d.profileMask == 0xF && d.stats.farMatches > 0,
        "decompress: dataset holds all four profiles and far matches",
        "profiles " + std::to_string(d.profileMask) + " far " + std::to_string(d.stats.farMatches));
  Check(d.compressedBytes < kDecompDatasetBytes * 8 / 10 && d.compressedBytes > kDecompDatasetBytes / 20,
        "decompress: dataset compressible but not trivial", std::to_string(d.compressedBytes) + " bytes");
  Check(d.originalHash == kDecompGoldenDecodedHash && d.compressedHash == kDecompGoldenCompressedHash,
        "decompress: dataset and compressed stream pinned (cross-compiler)",
        "original " + Hex(d.originalHash) + " compressed " + Hex(d.compressedHash));
  bool profilesRotate = false;
  for (uint64_t s = 1; s < 8; ++s)
    profilesRotate |= DecompProfileFor(s, 0) != DecompProfileFor(kDecompGoldenSeed, 0);
  Check(profilesRotate, "decompress: profile order depends on the seed");

  const uint32_t attr = RunDecompressAttributionTest();
  Check(attr == 0, "decompress: fault attribution (transient, compressed, history, persistent)",
        "failed bits " + std::to_string(attr));
  // Regression: data that changed while stored counted as a RAM error, although
  // the 4 MiB working set mostly stays in the CPU caches.
  DecompressJobResult fault;
  bool blame = true;
  for (DecompFault f : {DecompFault::Transient, DecompFault::Persistent, DecompFault::GoldenMismatch}) {
    fault.firstFault = f;
    blame &= DecompSuspectLp(fault, 6) == 6;
  }
  for (DecompFault f : {DecompFault::CompressedCorrupt, DecompFault::HistoryCorrupt}) {
    fault.firstFault = f;
    blame &= DecompSuspectLp(fault, 6) == -1;
  }
  fault.firstFault = DecompFault::Transient;
  fault.referenceCorrupt = true;
  Check(blame && DecompSuspectLp(fault, 6) == -1,
        "decompress: wrong output blames the core, changed data neither RAM nor a core for certain");

  const DecompressJobResult r = RunDecompressJob(kDecompGoldenSeed, kDecompChunks * 48, nullptr, nullptr, true);
  Check(r.passes == kDecompChunks && r.failures == 0 && !r.aborted &&
            r.firstFault == DecompFault::None && r.goldenChecks == 1 &&
            r.datasetSeed == kDecompGoldenSeed,
        "decompress job verifies passes and the full output against the fixed reference",
        "passes " + std::to_string(r.passes) + " failures " + std::to_string(r.failures));

  // The fixed corpus used to run in --mode decompress only, picked by job
  // number: a job revoked before its rebuild shifted the count and skipped it.
  bool seeds = DecompDatasetSeed(3, 0, 77) == 77 && DecompDatasetSeed(3, kDecompGoldenEvery, 77) == kDecompGoldenSeed;
  for (int worker : {0, 1, 15})
    for (uint64_t n = 0; n < 3 * kDecompGoldenEvery; ++n)
      seeds &= (DecompDatasetSeed(worker, n, std::nullopt) == kDecompGoldenSeed) == (n % kDecompGoldenEvery == 0);
  Check(seeds && DecompDatasetSeed(1, 1, std::nullopt) != DecompDatasetSeed(2, 1, std::nullopt) &&
            DecompDatasetSeed(1, 1, std::nullopt) != DecompDatasetSeed(1, 2, std::nullopt),
        "decompress: every worker starts with the fixed corpus and repeats it every 16 datasets");

  // Rebuild in steps (fresh thread = fresh dataset): the I/O hook runs while
  // the corpus is generated and compressed, a stop request ends the rebuild
  // early, and the next job repeats it completely.
  struct HookState {
    int calls = 0, stopAt = 0;
  };
  DecompressJobResult whole, cut, retry;
  HookState wholeHook, cutHook;
  std::thread([&] {
    const DecompPassHook hook = [](void *p) {
      HookState &h = *static_cast<HookState *>(p);
      if (++h.calls == h.stopAt) CurrentJob().stopped = true;
    };
    cutHook.stopAt = 5;
    cut = RunDecompressJob(kDecompGoldenSeed, kDecompChunks * 48, hook, &cutHook);
    CurrentJob().stopped = false;
    retry = RunDecompressJob(kDecompGoldenSeed, kDecompChunks * 48, hook, &wholeHook);
    whole = RunDecompressJob(1, 48, hook, &wholeHook);
  }).join();
  Check(cut.aborted && !cut.rebuilt && cut.passes == 0 && cut.failures == 0 && cutHook.calls <= 6,
        "decompress: a stop request ends a dataset rebuild within one chunk",
        std::to_string(cutHook.calls) + " steps");
  Check(retry.rebuilt && !retry.aborted && retry.failures == 0 && retry.goldenChecks == 1 &&
            whole.passes == 1 && !whole.rebuilt && wholeHook.calls == 3 * kDecompChunks + 1,
        "decompress: the next job repeats the rebuild; I/O is serviced twice per chunk meanwhile",
        std::to_string(wholeHook.calls) + " hook calls");
  Check(HashBytes(reinterpret_cast<const uint8_t *>("abcdefgh"), 8) !=
            HashBytes(reinterpret_cast<const uint8_t *>("abcdefgh"), 7),
        "hash: length-sensitive");
}
} // namespace

void RunDecompSelfTests(SelfCheckFn check) {
  TestHuffman(check);
  TestLzh(check);
  TestLzhCopies(check);
  TestDataset(check);
}
