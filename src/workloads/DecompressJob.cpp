// DecompressJob.cpp - Self-verifying decompression job: per-thread dataset
// (4 MiB in 16 LZH chunks), one chunk decoded and hashed per pass, fault
// attribution on a mismatch (decode again, re-hash compressed, history and
// original data).
#include "workloads/Decompress.h"
#include "workloads/Workloads.h"
#include <cstring>

namespace {
constexpr int kRegenerateJobs = 4; // fresh data every 4 jobs (variety)
constexpr size_t kAlign = 64;      // alignment rotation range (bytes)
using JobClock = std::chrono::steady_clock;
uint64_t StageNanos(JobClock::time_point from) {
  return (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(
      JobClock::now() - from).count();
}

struct DecompDataset {
  std::vector<uint8_t> original;           // kDecompDatasetBytes
  std::vector<uint8_t> compressed;         // all chunk blocks back to back
  std::vector<size_t> chunkAt, chunkLen;   // block offsets / sizes
  std::vector<uint64_t> chunkHash, compHash; // original / compressed chunk hashes
  std::vector<uint8_t> ring;               // decoded output (+ alignment and slack)
  std::vector<uint8_t> staging;            // input copy at a rotating alignment
  std::vector<uint32_t> table;             // compressor match table
  LzhScratch scratch;
  LzhStats stats;
  uint64_t jobs = 0, cycle = 0, passSeq = 0;
  uint64_t seed = 0;
  int next = 0;          // next chunk to decode
  size_t outAlign = 0;   // ring base offset of the current cycle
  bool valid = false;
  bool goldenPending = false;
};

// Returns false when interrupted (role change, stop): the dataset is then
// incomplete and stays invalid. A paused assignment parks here between chunks.
bool Build(DecompDataset &ds, uint64_t seed, DecompPassHook hook = nullptr, void *hookCtx = nullptr) {
  ds.seed = seed;
  ds.valid = false;
  ds.goldenPending = seed == kDecompGoldenSeed;
  ds.original.resize(kDecompDatasetBytes);
  ds.table.assign((size_t)1 << LZH_HASH_BITS, 0xFFFFFFFFu);
  ds.chunkAt.assign(kDecompChunks, 0);
  ds.chunkLen.assign(kDecompChunks, 0);
  ds.chunkHash.assign(kDecompChunks, 0);
  ds.compHash.assign(kDecompChunks, 0);
  const size_t bound = LzhCompressBound(kDecompChunkBytes);
  ds.compressed.resize(bound * kDecompChunks);
  ds.stats = LzhStats{};
  size_t at = 0;
  bool ok = true;
  for (int c = 0; c < kDecompChunks; ++c) {
    if (StopRequested()) [[unlikely]]
      return false;
    const size_t start = (size_t)c * kDecompChunkBytes;
    GenerateDecompChunk(ds.original.data(), seed, c);
    if (hook) hook(hookCtx);
    const size_t len = LzhCompressChunk(ds.original.data(), start, kDecompChunkBytes, ds.table.data(),
                                        ds.compressed.data() + at, bound, &ds.stats);
    ok &= len != 0;
    ds.chunkAt[c] = at;
    ds.chunkLen[c] = len;
    ds.chunkHash[c] = HashBytes(ds.original.data() + start, kDecompChunkBytes);
    ds.compHash[c] = HashBytes(ds.compressed.data() + at, len);
    at += len;
    if (hook) hook(hookCtx);
  }
  ds.compressed.resize(at);
  ds.ring.assign(kDecompDatasetBytes + kAlign + LZH_OUT_SLACK, 0);
  ds.staging.assign(bound + kAlign, 0);
  ds.next = 0;
  ds.valid = ok;
  return true;
}

// Decodes chunk c from the staging copy into the ring; returns its hash
// (~expected on malformed input).
uint64_t DecodeChunk(DecompDataset &ds, int c, const uint8_t *src, DecompressJobResult *timing = nullptr) {
  uint8_t *base = ds.ring.data() + ds.outAlign;
  const size_t start = (size_t)c * kDecompChunkBytes;
  if (!timing) {
    const size_t got = LzhDecompressChunk(src, ds.chunkLen[c], base, start, kDecompChunkBytes, ds.scratch);
    return got == kDecompChunkBytes ? HashBytes(base + start, kDecompChunkBytes) : ~ds.chunkHash[c];
  }
  const auto decodeStart = JobClock::now();
  const size_t got = LzhDecompressChunk(src, ds.chunkLen[c], base, start, kDecompChunkBytes, ds.scratch);
  const auto verifyStart = JobClock::now();
  timing->decodeNs += (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(
      verifyStart - decodeStart).count();
  const uint64_t hash = got == kDecompChunkBytes ? HashBytes(base + start, kDecompChunkBytes)
                                               : ~ds.chunkHash[c];
  timing->verifyNs += StageNanos(verifyStart);
  return hash;
}

// One pass: copy chunk `c` to a rotating input alignment, decode, hash.
// `corruptStagingForTest` flips a byte of the copy only (self-test: a fault
// between memory and the decoder that a second decode does not see).
uint64_t DecodePass(DecompDataset &ds, int c, bool corruptStagingForTest = false,
                    DecompressJobResult *timing = nullptr) {
  const size_t inAlign = (size_t)((ds.passSeq++ * 7) % kAlign);
  uint8_t *src = ds.staging.data() + inAlign;
  const auto copyStart = timing ? JobClock::now() : JobClock::time_point{};
  std::memcpy(src, ds.compressed.data() + ds.chunkAt[c], ds.chunkLen[c]);
  if (timing) timing->copyNs += StageNanos(copyStart);
  if (corruptStagingForTest) src[ds.chunkLen[c] / 2] ^= 0x10;
  return DecodeChunk(ds, c, src, timing);
}

// Attribution of a failed pass of chunk c (see DecompFault).
DecompFault Attribute(DecompDataset &ds, int c, bool &referenceCorrupt) {
  const size_t start = (size_t)c * kDecompChunkBytes;
  referenceCorrupt = HashBytes(ds.original.data() + start, kDecompChunkBytes) != ds.chunkHash[c];
  if (HashBytes(ds.compressed.data() + ds.chunkAt[c], ds.chunkLen[c]) != ds.compHash[c])
    return DecompFault::CompressedCorrupt;
  const uint8_t *base = ds.ring.data() + ds.outAlign;
  for (int h = 0; h < c; ++h)
    if (HashBytes(base + (size_t)h * kDecompChunkBytes, kDecompChunkBytes) != ds.chunkHash[h])
      return DecompFault::HistoryCorrupt;
  const uint64_t again = DecodeChunk(ds, c, ds.compressed.data() + ds.chunkAt[c]);
  return again == ds.chunkHash[c] ? DecompFault::Transient : DecompFault::Persistent;
}

void StartCycle(DecompDataset &ds) {
  ds.next = 0;
  ds.outAlign = (size_t)((ds.cycle++ * 8 + 8) % kAlign); // new output alignment per cycle
}

DecompDataset &ThreadDataset() {
  static thread_local DecompDataset ds;
  return ds;
}
} // namespace

const char *DecompFaultName(DecompFault f) {
  switch (f) {
  case DecompFault::None: return "none";
  case DecompFault::Transient: return "transient CPU fault (second decode of the same input correct)";
  case DecompFault::CompressedCorrupt: return "compressed data changed in memory";
  case DecompFault::HistoryCorrupt: return "an earlier decoded chunk changed in memory";
  case DecompFault::Persistent: return "persistent CPU fault (wrong twice from intact inputs)";
  case DecompFault::GoldenMismatch: return "decoded corpus differs from the fixed reference";
  }
  return "?";
}

uint64_t DecompDatasetSeed(int worker, uint64_t dataset, std::optional<uint64_t> firstSeed) {
  if (dataset == 0 && firstSeed) return *firstSeed;
  if (dataset % kDecompGoldenEvery == 0) return kDecompGoldenSeed;
  return Mix64(((uint64_t)worker << 48) ^ dataset ^ firstSeed.value_or(0xDEC0DE));
}

DecompressJobResult RunDecompressJob(uint64_t seed, int complexity, DecompPassHook hook,
                                     void *hookCtx, bool profile) {
  DecompDataset &ds = ThreadDataset();
  DecompressJobResult res;
  if (!ds.valid || (ds.jobs % kRegenerateJobs) == 0) {
    const auto buildStart = profile ? JobClock::now() : JobClock::time_point{};
    if (!Build(ds, seed, hook, hookCtx)) {
      res.aborted = true;
      res.datasetSeed = seed;
      return res;
    }
    if (profile) res.buildNs = StageNanos(buildStart);
    StartCycle(ds);
    res.rebuilt = true;
    res.compressedBytes = ds.compressed.size();
    res.farMatches = ds.stats.farMatches;
    for (int c = 0; c < kDecompChunks; ++c) res.profileMask |= 1u << (int)DecompProfileFor(seed, c);
  }
  res.datasetSeed = ds.seed;
  ++ds.jobs;
  if (!ds.valid) {
    res.failures = 1;
    res.firstFault = DecompFault::Persistent; // the compressor itself failed
    return res;
  }
  const uint64_t passes = (uint64_t)std::max(1, std::clamp(complexity, 1, MAX_JOB_COMPLEXITY) / 48);
  for (uint64_t p = 0; p < passes; ++p) {
    if (StopRequested()) [[unlikely]] {
      res.aborted = true;
      break;
    }
    if (ds.next == kDecompChunks) StartCycle(ds);
    const int c = ds.next++;
    const uint64_t h = DecodePass(ds, c, false, profile ? &res : nullptr);
    ++res.passes;
    if (h != ds.chunkHash[c]) [[unlikely]] {
      bool refBad = false;
      const DecompFault fault = Attribute(ds, c, refBad);
      if (res.failures == 0) {
        res.firstBadHash = h;
        res.expectedHash = ds.chunkHash[c];
        res.firstChunk = c;
        res.firstFault = fault;
        res.referenceCorrupt = refBad;
      }
      ++res.failures;
      StartCycle(ds); // later chunks would decode from the wrong history
      // Data that changed in memory fails every cycle: report it once.
      if (fault == DecompFault::CompressedCorrupt || fault == DecompFault::HistoryCorrupt) break;
    } else if (ds.goldenPending && c + 1 == kDecompChunks) {
      ds.goldenPending = false;
      const auto verifyStart = profile ? JobClock::now() : JobClock::time_point{};
      const uint64_t decoded = HashBytes(ds.ring.data() + ds.outAlign, kDecompDatasetBytes);
      if (profile) res.verifyNs += StageNanos(verifyStart);
      ++res.goldenChecks;
      if (decoded != kDecompGoldenDecodedHash) {
        if (res.failures == 0) {
          res.firstBadHash = decoded;
          res.expectedHash = kDecompGoldenDecodedHash;
          res.firstFault = DecompFault::GoldenMismatch;
        }
        ++res.failures;
        break;
      }
    }
    if (hook) hook(hookCtx);
  }
  // A failing dataset may itself be corrupted in memory; rebuild it so one
  // fault is reported once instead of on every following job.
  if (res.failures) ds.valid = false;
  return res;
}

DecompDatasetDigest DecompDatasetDigestFor(uint64_t seed) {
  DecompDataset ds;
  Build(ds, seed);
  DecompDatasetDigest d;
  d.originalHash = HashBytes(ds.original.data(), ds.original.size());
  d.compressedHash = ds.valid ? HashBytes(ds.compressed.data(), ds.compressed.size()) : 0;
  d.compressedBytes = ds.compressed.size();
  d.stats = ds.stats;
  for (int c = 0; c < kDecompChunks; ++c) d.profileMask |= 1u << (int)DecompProfileFor(seed, c);
  // Every chunk decodes back to the original (history in place).
  StartCycle(ds);
  for (int c = 0; c < kDecompChunks && ds.valid; ++c)
    if (DecodePass(ds, c) != ds.chunkHash[c]) d.compressedHash = 0;
  return d;
}

uint32_t RunDecompressAttributionTest() {
  uint32_t fail = 0;
  DecompDataset ds;
  Build(ds, 0xA77B);
  if (!ds.valid) return 1;
  auto decodeUpTo = [&](int c) { // history 0..c-1 in place
    StartCycle(ds);
    for (int h = 0; h < c; ++h) DecodePass(ds, h);
  };
  bool ref = false;
  // A one-time fault on the way to the decoder: the second decode is correct.
  decodeUpTo(5);
  if (DecodePass(ds, 5, true) == ds.chunkHash[5] || Attribute(ds, 5, ref) != DecompFault::Transient || ref)
    fail |= 2;
  // The compressed chunk changed in memory.
  decodeUpTo(6);
  ds.compressed[ds.chunkAt[6] + ds.chunkLen[6] / 3] ^= 0x01;
  if (DecodePass(ds, 6) == ds.chunkHash[6] || Attribute(ds, 6, ref) != DecompFault::CompressedCorrupt)
    fail |= 4;
  ds.compressed[ds.chunkAt[6] + ds.chunkLen[6] / 3] ^= 0x01;
  // An earlier decoded chunk (match source) changed in memory.
  decodeUpTo(9);
  uint8_t *base = ds.ring.data() + ds.outAlign;
  for (size_t i = 0; i < 8 * kDecompChunkBytes; i += 4099) base[i] ^= 0x40;
  if (Attribute(ds, 9, ref) != DecompFault::HistoryCorrupt) fail |= 8;
  // Decoded wrong twice from intact data (simulated by a wrong expectation).
  decodeUpTo(3);
  ds.chunkHash[3] ^= 1;
  if (DecodePass(ds, 3) == ds.chunkHash[3] || Attribute(ds, 3, ref) != DecompFault::Persistent) fail |= 16;
  ds.chunkHash[3] ^= 1;
  // The original copy changed: flagged next to the attribution.
  ds.original[2 * kDecompChunkBytes + 77] ^= 0x80;
  decodeUpTo(2);
  if (DecodePass(ds, 2, true) == ds.chunkHash[2] || Attribute(ds, 2, ref) != DecompFault::Transient || !ref)
    fail |= 32;
  return fail;
}
