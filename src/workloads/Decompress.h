// Decompress.h - LZH codec (LZ77 + canonical Huffman), dataset generator and
// the self-verifying decompression workload.
#pragma once
#include "core/Common.h"
#include "workloads/Huffman.h"

// Dataset: kDecompChunks chunks of kDecompChunkBytes (4 MiB). Each chunk is
// one compressed block; its matches may reach back into earlier chunks
// (24-bit offsets, at most LZH_WINDOW bytes), as in a streamed game archive
// whose blocks share a dictionary window.
constexpr size_t kDecompChunkBytes = 256 * 1024;
constexpr int kDecompChunks = 16;
constexpr size_t kDecompDatasetBytes = kDecompChunkBytes * kDecompChunks;
constexpr uint64_t kDecompGoldenSeed = 0x5EED;
constexpr uint64_t kDecompGoldenDecodedHash = 0xdc859a864391d4beull;
constexpr uint64_t kDecompGoldenCompressedHash = 0x46e20a88f2d2a564ull;
constexpr size_t LZH_MIN_MATCH = 4;
constexpr size_t LZH_WINDOW = kDecompDatasetBytes - 1; // max offset (< 2^24)
constexpr size_t LZH_HASH_BITS = 16;
constexpr size_t LZH_TAIL = 12; // last bytes of a chunk stay literals (wild-copy slack)
constexpr size_t LZH_OUT_SLACK = 16; // decode buffers need this many bytes past the chunk

// Block layout (one chunk):
//   u32 rawSize, u32 sequences, u32 literals, u32 extraBytes
//   Huffman block of the literal bytes, Huffman block of the token bytes
//   extras: per sequence [literal length continuation (255...)]
//           [offset, 3 bytes LE, except in the last sequence]
//           [match length continuation (255...)]
// token = min(literals, 15) << 4 | min(matchLen - 4, 15); the last sequence
// carries literals only.
struct LzhStats {
  uint64_t sequences = 0, matches = 0, farMatches = 0; // far: offset beyond the chunk start
  uint64_t literals = 0, matchBytes = 0;
};
size_t LzhCompressBound(size_t n);
// Compresses data[start, start + n) with data[0, start) as history. `table`
// (1 << LZH_HASH_BITS entries, 0xFFFFFFFF = empty) carries match candidates
// across the chunks of one dataset. Returns the block size, 0 if cap is short.
size_t LzhCompressChunk(const uint8_t *data, size_t start, size_t n, uint32_t *table,
                        uint8_t *dst, size_t cap, LzhStats *stats = nullptr);

struct LzhScratch {
  std::vector<uint8_t> literals, tokens; // literals: LZH_OUT_SLACK bytes of copy slack
  HuffDecoder dec;
};
// Decodes a block into out[start, start + n) with out[0, start) as history;
// out must have LZH_OUT_SLACK bytes after start + n. Returns n, or SIZE_MAX
// for malformed input; never reads src beyond srcLen or touches out outside
// [0, start + n + LZH_OUT_SLACK).
size_t LzhDecompressChunk(const uint8_t *src, size_t srcLen, uint8_t *out, size_t start, size_t n,
                          LzhScratch &scratch);

// Data profiles of a dataset chunk; every dataset holds all four (rotation
// offset by the seed), each with far repeats from earlier chunks.
enum class DecompProfile { Text, Records, Floats, Noise };
DecompProfile DecompProfileFor(uint64_t seed, int chunk);
// Generates the dataset: dst[0, kDecompDatasetBytes). Integer-only.
void GenerateDecompDataset(uint8_t *dst, uint64_t seed);
// Chunk c only; its far repeats copy from the chunks before it.
void GenerateDecompChunk(uint8_t *dst, uint64_t seed, int c);
// Corpus seed of a worker's n-th dataset: the fixed corpus first and every
// kDecompGoldenEvery datasets (its decoded output is compared with an embedded
// digest), otherwise a seed of its own. `firstSeed` (--decomp-seed) replaces
// the very first one. Pure (unit tested).
constexpr uint64_t kDecompGoldenEvery = 16;
uint64_t DecompDatasetSeed(int worker, uint64_t dataset, std::optional<uint64_t> firstSeed);
// 4-lane multiply/rotate hash with a 64-bit divide folded in every 64 bytes.
uint64_t HashBytes(const uint8_t *p, size_t n);

// What a failed pass was attributed to (decode again, re-hash the inputs).
enum class DecompFault {
  None,
  Transient,         // second decode of the same input correct: transient CPU fault
  CompressedCorrupt, // compressed chunk changed in memory since it was written
  HistoryCorrupt,    // an earlier decoded chunk (match source) changed in memory
  Persistent,        // wrong twice from intact inputs: persistent CPU fault
  GoldenMismatch,    // a known complete corpus differed from the pinned output
};
const char *DecompFaultName(DecompFault f);

struct DecompressJobResult {
  uint64_t passes = 0;
  uint64_t failures = 0;      // passes whose output did not match the original
  bool aborted = false;
  uint64_t firstBadHash = 0;
  uint64_t expectedHash = 0;
  int firstChunk = -1;        // chunk of the first failure
  DecompFault firstFault = DecompFault::None;
  bool referenceCorrupt = false; // the original data also changed in memory
  uint64_t datasetSeed = 0;
  uint64_t goldenChecks = 0;
  uint64_t buildNs = 0, copyNs = 0, decodeNs = 0, verifyNs = 0;
  // Dataset completely rebuilt by this job from the seed passed to it
  // (diagnostics): compressed size, matches that reach into earlier chunks,
  // profiles present (bit per DecompProfile).
  bool rebuilt = false;
  size_t compressedBytes = 0;
  uint64_t farMatches = 0;
  uint32_t profileMask = 0;
};

// Called after every decompression pass (one chunk, well under 1 ms) and
// twice per chunk while a dataset is rebuilt: lets the I/O stream worker
// service its in-flight reads, so the device queue never runs dry.
using DecompPassHook = void (*)(void *ctx);

// One decompression job on the calling thread: decodes `complexity / 48`
// chunks in dataset order (one per pass) and verifies each against the
// original's hash. The dataset is regenerated from `seed` every 4 jobs; the
// input is copied to a rotating alignment every pass, the output ring moves
// to a new alignment every cycle through the chunks. An interrupted rebuild
// (`aborted`, not `rebuilt`) is repeated by the next job.
DecompressJobResult RunDecompressJob(uint64_t seed, int complexity,
                                     DecompPassHook hook = nullptr, void *hookCtx = nullptr,
                                     bool profile = false);
// Self-test hooks: dataset digest (compressed + original hashes, stats) and
// the fault attribution scenarios (returns failed-check bits).
struct DecompDatasetDigest {
  uint64_t originalHash = 0, compressedHash = 0;
  size_t compressedBytes = 0;
  LzhStats stats;
  uint32_t profileMask = 0;
};
DecompDatasetDigest DecompDatasetDigestFor(uint64_t seed);
uint32_t RunDecompressAttributionTest();
