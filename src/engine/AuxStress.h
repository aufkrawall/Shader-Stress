// AuxStress.h - Verified RAM and storage testers (pattern helpers + control).
// Both run on pinned pool workers (WorkerRole::Ram / WorkerRole::Stream), one
// role per logical CPU slot: no extra threads, no oversubscription, and the
// I/O path never parks its worker while CPU work is available.
#pragma once
#include "core/Common.h"

// ---------------------------------------------------------------------------
// Pattern helpers (pure functions, unit tested by --self-test)
// ---------------------------------------------------------------------------
// Address-dependent 64-bit pattern: every word differs, ~50% bit toggles
// between neighbours and between passes, aliasing/addressing faults show up as
// mismatches.
inline uint64_t PatternWord(uint64_t index, uint64_t seed) {
  uint64_t x = (index + seed) * 0x9E3779B97F4A7C15ull;
  return x ^ (x >> 29) ^ seed;
}

// Bytes of the "MemAvailable" line of /proc/meminfo, 0 without one. Pure (unit tested).
uint64_t ParseMemAvailable(const std::string &meminfo);

struct PatternError {
  uint64_t index = 0;     // word index within the verified region
  uint64_t expected = 0;
  uint64_t actual = 0;
  // A transient record retains the first observation at this exact word.
  // transientMask identifies the bits that did not recur at that word.
  bool transient = false;
  uint64_t transientMask = 0;
};

// Writes PatternWord(base + i, seed) ^ invert to p[0..n).
void FillPattern(uint64_t *p, size_t n, uint64_t base, uint64_t seed, uint64_t invert);
// Fill direction / store kind of a pass: even passes ascending with normal
// stores, odd passes descending with streaming (non-temporal) stores, which
// bypass the caches (x64; normal stores elsewhere).
enum class RamFill { Ascending, DescendingStream };
RamFill RamFillFor(uint64_t pass);
bool RamHasStreamingStores();
void FillPatternMode(uint64_t *p, size_t n, uint64_t base, uint64_t seed, uint64_t invert,
                     RamFill mode);
// Verify granularity: differences are collected branch-free per 4 KiB block;
// a block with a difference is dropped from the caches (x64) and re-read.
constexpr size_t RAM_VERIFY_BLOCK_WORDS = 4096 / sizeof(uint64_t);
// Verifies p[0..n); returns the error count and records up to maxRecords.
// A mismatching word of the re-read is one error. At each word, bits seen
// only on the first read count as a separate transient error. `rescan`
// (default: p) lets the self-test supply a different re-read buffer.
size_t VerifyPattern(const uint64_t *p, size_t n, uint64_t base, uint64_t seed,
                     uint64_t invert, PatternError *records, size_t maxRecords,
                     size_t *recorded, const uint64_t *rescan = nullptr);
// Number of independent dependent-read chains walked by RandomVerify.
constexpr int RAM_RANDOM_CHAINS = 16;
// Dependent random reads (latency/row-switch stress) over p[0..n), each value
// verified. RAM_RANDOM_CHAINS chains are interleaved: within a chain the next
// address depends on the value just read, chains are independent so the core
// keeps several DRAM misses in flight. Exactly `steps` reads in total. A wrong
// word is evicted, re-read and classified like in VerifyPattern (`rescan` as
// there), so a bad transfer is told from a stored fault.
size_t RandomVerify(const uint64_t *p, size_t n, uint64_t base, uint64_t seed,
                    uint64_t invert, uint64_t steps, uint64_t walkSeed,
                    PatternError *records, size_t maxRecords, size_t *recorded,
                    const uint64_t *rescan = nullptr);
// Random reads per full RAM pass over `words` words.
uint64_t RamRandomStepsFor(uint64_t words);

// Random-order inversion (one 64-byte cache line = RAM_LINE_WORDS words):
// visits `count` lines from line *pos, stepping (pos + step) mod lines; each
// line is verified against pattern ^ invert, then its complement is written.
// With gcd(step, lines) == 1 (RamCoprimeStep), `lines` steps visit every line
// exactly once; *pos carries the walk across interrupted slices.
constexpr size_t RAM_LINE_WORDS = 8;
// Lines prefetched ahead of the inversion walk. 5700X, one core, 1 GiB, LLVM
// v3: 4 lines 4.7 GiB/s, 16 lines 6.0, 24 lines 7.2, 32 and 48 lines 7.2.
constexpr uint64_t RAM_INVERT_LOOKAHEAD = 24;
uint64_t RamCoprimeStep(uint64_t lines);
size_t InvertLinesRandomOrder(uint64_t *p, uint64_t lines, uint64_t base, uint64_t seed,
                              uint64_t invert, uint64_t step, uint64_t *pos, uint64_t count,
                              PatternError *records, size_t maxRecords, size_t *recorded);
// Write-then-immediate-read: per 4 KiB block, streams pattern ^ invert to
// memory (non-temporal: the read-back cannot hit the cache), fences and
// verifies it at once (DRAM write-to-read turnaround). x64 only: the burst
// phase is skipped where RamHasStreamingStores() is false.
size_t BurstWriteVerify(uint64_t *p, size_t n, uint64_t base, uint64_t seed, uint64_t invert,
                        PatternError *records, size_t maxRecords, size_t *recorded);

// Distance (bytes) an ascending fill must be ahead before its first regions are
// verified: at least the largest L3, so the check reads DRAM and not a cache.
uint64_t RamEarlyVerifyGapBytes(uint64_t l3Bytes);

// Phases of a RAM pass, in order: fill, then verify and random reads (odd
// passes read randomly first, so data dwells while its neighbours are
// accessed), random-order inversion, sequential complement verify, burst.
enum class RamPhase { Fill, Verify, Random, Invert, Complement, Burst };
constexpr int kRamPhases = 6;
int RamPassPhases(uint64_t pass, RamPhase out[kRamPhases]); // returns the phase count
const wchar_t *RamPhaseName(RamPhase p);

// I/O pattern: every 4 KiB block carries words derived from its block index,
// so stale, misdirected or corrupted reads are all detected.
void FillIoChunk(uint64_t *p, uint64_t firstBlock, size_t blocks, uint64_t seed);
// Verifies `blocks` blocks and folds them into `hash`. Returns the mismatch
// count; `first` receives the first mismatch (index = file byte offset).
size_t VerifyIoChunk(const uint64_t *p, uint64_t firstBlock, size_t blocks, uint64_t seed,
                     PatternError &first);

// ---------------------------------------------------------------------------
// RAM testers (WorkerRole::Ram)
// ---------------------------------------------------------------------------
constexpr int RAM_MAX_TESTERS = 1024;
// Number of RAM tester slots next to other work for a given worker pool size
// (1; 2 from 8 logical CPUs, 3 from 24, 4 from 32).
int RamThreadCountFor(int logicalCpus);
// Bytes the RAM testers would allocate in total right now (0 = unavailable):
// --ram-mb, else 70% of free memory (capped at 16 GiB in dynamic mode only).
uint64_t ComputeRamTestBytes();
// Least memory per tester of the all-core RAM phase. Smaller test sizes use
// fewer testers, so each still has more than it finds in its own caches.
constexpr uint64_t RAM_POOL_MIN_SHARE = 64ull << 20;
// A tester does not start with less than this.
constexpr uint64_t RAM_MIN_SHARE = 16ull << 20;
// Dynamic mode: testers that share the test memory, one per fast core (all of
// them run in the RAM phase, `mixed` at a time elsewhere). Pure (unit tested).
int RamPoolTestersFor(int fastCores, int mixed, uint64_t bytes);
// Fixes the memory and number of testers for a run, before the first one
// allocates: free memory shrinks with every tester, so measuring it per tester
// gave the later ones less. 0 bytes = measure at allocation (self-test). Fewer
// testers than asked for when each would get less than RAM_MIN_SHARE.
void ConfigureRamPool(uint64_t bytes, int testers);
int RamPoolTesters(); // at least 1
// Runs RAM tester `testerIdx` (of `testerCount`) on the calling pinned worker
// until its current pass completes or the worker's role changes. Interrupted
// passes resume where they stopped (on whichever worker holds the role next).
// Returns false when the tester is unavailable (allocation failed); the caller
// then keeps the slot busy with other work. Mismatches are reported as soon as
// a step detects them. `maxSteps` (8 MiB fill/verify chunks or random-read
// blocks) ends the slice early; only the self-test limits it.
bool RunRamTesterSlice(int workerIdx, int testerIdx, int testerCount,
                       uint64_t maxSteps = ~0ull);
// Flips bits of one word of tester `testerIdx` (self-test fault injection);
// false when the tester holds no memory or the index is out of range.
bool RamTesterCorruptForTest(int testerIdx, uint64_t wordIdx, uint64_t xorMask);
// Frees all RAM tester memory (waits for a running slice). True if any was held.
bool ReleaseRamTesters();

// ---------------------------------------------------------------------------
// I/O streamer (WorkerRole::Stream)
// ---------------------------------------------------------------------------
constexpr int IO_QUEUE_DEPTH = 16;               // uncached requests kept in flight
constexpr int IO_DEPTH_PER_WORKER = 2; // storage-only test: the drive reads while the worker unpacks
constexpr size_t IO_MAX_REQUEST = 1024 * 1024;   // largest read (slot buffer size)
constexpr size_t IO_GEN_CHUNK = 64 * 1024;       // rewrite unit carrying a generation tag
constexpr uint64_t IO_WRITE_BUDGET_PER_HOUR = 2ull << 30; // default rewrite budget
constexpr uint64_t IO_WRITE_UNLIMITED = ~0ull;   // self-test: rewrite whenever possible

struct IoStreamStats {
  uint64_t reads = 0, readBytes = 0;   // verified reads
  uint64_t writes = 0, writeBytes = 0; // 64 KiB chunk rewrites
  uint64_t writeBytesIssued = 0, writeReadbacks = 0;
  uint64_t firstSweepVerified = 0, sweeps = 0;
  uint64_t serviceCalls = 0;   // Service() calls in the read phase
  uint64_t pendingCalls = 0;   // ... that found every transfer still in flight (device-bound)
  uint64_t drainedCalls = 0;   // ... that found every transfer complete (service too rare)
  // Transfers completed while an older one was still in flight. With mixed
  // sizes and a queue deeper than 1 this stays 0 only when the OS or the
  // driver runs the requests one after another.
  uint64_t overtakes = 0;
  uint64_t readFailures = 0, writeFailures = 0;
  uint64_t transientMismatches = 0;  // re-read clean (transfer / buffer error)
  uint64_t staleMismatches = 0;      // both reads returned the previous generation
  uint64_t persistentMismatches = 0; // both reads returned the same wrong data
  uint64_t changedMismatches = 0, rereadFailures = 0;
  uint64_t quarantinedChunks = 0;    // excluded from verification until rewritten
  uint64_t skippedBytes = 0;         // read bytes of excluded chunks (not verified)
  // Compressed blocks (storage-only test, IoAssets.h): blocks in the file,
  // blocks unpacked from a read, reads whose stored bytes were wrong (also
  // counted by kind above), intact blocks that were unpacked wrong.
  uint64_t assetCount = 0, assetsUnpacked = 0, assetMismatches = 0, assetUnpackErrors = 0;
  uint32_t sectorSize = 0;     // alignment in use (queried)
  int queueDepth = 0;          // requests in flight (1 when the back end is synchronous)
  bool ready = false;          // pattern file written, reads running
  bool disabled = false;       // gave up for this run (create/read failures)
};

// Self-test fault injection: the next completed read is corrupted after the
// transfer; the next rewrite keeps the old data (lost write) or writes one
// wrong word. After a write fault no further rewrites start until resumed.
// Unpack*: the next compressed block arrives intact but is unpacked wrong once
// or twice, or changes in memory first.
enum class IoTestFault {
  None, CorruptNextRead, DifferentRetry, LoseNextWrite, CorruptNextWrite,
  UnpackOnce, UnpackTwice, UnpackBuffer
};

// Pattern generations: a chunk rewritten with generation g holds
// PatternWord(..., IoGenerationSeed(seed, g)); generation 0 = created file.
uint64_t IoGenerationSeed(uint64_t seed, uint16_t gen);
// Read size for a random value: 4 KiB - 1 MiB, 64 KiB most common.
uint32_t IoReadSizeFor(uint64_t r);

class IoBackend;

// Pattern file + asynchronous verified I/O, driven by Service() calls from
// the worker that holds the stream role (between decompression passes). The
// worker never waits for the device unless it asks to (block = true). Reads
// of mixed sizes at random sector-aligned offsets, IO_QUEUE_DEPTH in flight;
// within `writeBytesPerHour` 64 KiB chunks are rewritten with a new
// generation (never while a read of the same range is in flight). A mismatch
// is re-read uncached and classified transient / stale / persistent; data
// wrong on the device is excluded until rewritten. Platform back ends:
// IoBackend.h (Windows overlapped; Linux io_submit / macOS POSIX AIO,
// cross-compiled only).
// Not thread-safe: callers serialize (IoStreamMutex for the global instance).
class IoStreamer {
public:
  IoStreamer();
  ~IoStreamer();
  IoStreamer(const IoStreamer &) = delete;
  IoStreamer &operator=(const IoStreamer &) = delete;

  // Sets file path/size/seed and the rewrite budget (0 = read-only); the file
  // is created incrementally by Service(). `assetBytes` > 0 appends an area of
  // compressed blocks, which then get 7 of 8 requests.
  void Configure(const std::wstring &path, uint64_t bytes, uint64_t seed, int queueDepth,
                 uint64_t writeBytesPerHour = IO_WRITE_BUDGET_PER_HOUR, uint64_t assetBytes = 0);
  // Same, with a caller-supplied backend (deterministic unit tests).
  void ConfigureForTest(std::unique_ptr<IoBackend> backend, const std::wstring &path,
                        uint64_t bytes, uint64_t seed, int queueDepth,
                        uint64_t writeBytesPerHour = IO_WRITE_BUDGET_PER_HOUR,
                        uint64_t assetBytes = 0);
  bool Configured() const;
  // One bounded step. Create phase: writes one 256 KiB chunk (then flushes,
  // reopens uncached and issues the queue). Read phase: completes and
  // re-issues every finished transfer; with block = true first waits for one.
  void Service(bool block);
  // Cancels and drains in-flight I/O, closes and deletes the file. Idempotent.
  void Shutdown(bool quiet = false);
  IoStreamStats Stats() const;
  void InjectForTest(IoTestFault fault);
  void ResumeWritesForTest();

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

std::mutex &IoStreamMutex();
IoStreamer &GlobalIoStreamer();
// Temp file path for the streamer (`tag` distinguishes self-test files), in
// IoDirectory() or, when that is empty, the system temp folder.
std::wstring IoTempFilePath(const wchar_t *tag);
// Process id in the name of a storage tester file ("ShaderStress_io_1234.tmp",
// "ShaderStress_io_7_1234.tmp"), 0 for any other name. Pure (unit tested).
uint64_t IoFileOwner(const std::wstring &name);
// Deletes such files in IoDirectory() whose program no longer runs (after a
// freeze or power loss nobody else does). Returns their number.
int RemoveLeftoverIoFiles();
// The same once per folder: at a run start and when another folder is chosen.
void CleanIoFolderOnce();
// The streamer names its file here while it exists: one with this process's
// number is otherwise taken for a leftover (process numbers are used again).
void MarkIoFile(const std::wstring &path, bool inUse);
// Folder of the streamer's file (--io-path, GUI); empty = temp folder.
// Thread-safe; applies the next time the streamer is configured.
void SetIoDirectory(const std::wstring &dir);
std::wstring IoDirectory();
// An existing directory (writable, where that can be checked up front).
bool IsUsableIoDirectory(const std::wstring &dir);
// Shuts the global streamer down (waits for its current holder). True if it was
// configured. `onlyDisabled`: leaves a working one alone.
bool ReleaseIoStream(bool onlyDisabled = false);

// Display helpers
struct AuxStatus {
  int ramThreads = 0;
  uint64_t ramBytes = 0;     // currently allocated
  uint64_t ramPasses = 0;
  bool ioReady = false;
  uint64_t ioReads = 0;
};
AuxStatus GetAuxStatus();
void AuxStatusSetRam(int threads, uint64_t bytesDelta, uint64_t passesDelta);
void AuxStatusSetIo(bool ready, uint64_t readsDelta);
void AuxStatusReset();
