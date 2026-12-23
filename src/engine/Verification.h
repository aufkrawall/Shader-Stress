// Verification.h - Redundant job verification and hardware-error accounting
#pragma once
#include "core/Common.h"
#include <map>

// Every compute job is executed twice: the global job stream hands out
// sequence numbers whose pair id (seq >> 1) determines seed and complexity,
// so two consecutive jobs — normally picked up by different cores — compute
// the identical problem. Results meet in the pair table and are compared.
struct JobSpec {
  uint64_t seq = 0;
  uint64_t pairId = 0;
  uint64_t seed = 0;
  int complexity = 0;
  uint64_t run = 0; // job stream (run seed) the job came from
};

// Deterministic complexity for a pair: benchmark BENCH_JOB_COMPLEXITY,
// steady / core-cycle 12000, dynamic heavy-tailed.
int ComplexityForPair(uint64_t pairId, uint64_t runSeed, int mode);
// Largest job while only one or two cores compute (short visits per core).
constexpr int LIGHT_LOAD_MAX_COMPLEXITY = 20000;
// Upper limit for a job taken now: dynamic mode's spike jobs (up to 500k, close
// to a second) would outlast a core's visit in the single-core phases and end
// aborted, unverified. Unlimited everywhere else. Pure (unit tested).
int MaxJobComplexity(int mode, int activeComputeWorkers);
// Seed for a pair.
uint64_t SeedForPair(uint64_t pairId, uint64_t runSeed);

// Steady-clock time in ns (benchmark window). Injectable for tests.
using SteadyNsFn = int64_t (*)();
int64_t SteadyNowNs();
constexpr uint64_t kNoWindowJobs = ~0ull;

// The compute job stream. Sequence number, run seed and the benchmark
// window's job range change under one lock: a job's (seq, run) pair stays
// consistent across a restart, and because a take reads the clock under the
// lock, start times rise with sequence numbers. The jobs started before the
// window deadline are therefore exactly the sequence numbers below the range
// end, which the first take at or after the deadline (or the cut) fixes.
class JobStream {
public:
  explicit JobStream(SteadyNsFn clock = SteadyNowNs) : clock_(clock) {}
  void Reset(uint64_t runSeed); // sequence 0, no window
  // Benchmark window `generation` (> 0) ends at deadlineNs; call before its jobs start.
  void BeginWindow(uint64_t generation, int64_t deadlineNs);
  JobSpec Take(int mode, int maxComplexity = MAX_JOB_COMPLEXITY);
  uint64_t Issued();
  uint64_t RunSeed();
  // Number of sequence numbers whose job started before the deadline of
  // window `generation`. Call after the deadline; later takes stay outside.
  // kNoWindowJobs when that window is no longer the current one.
  uint64_t CloseWindow(uint64_t generation);

private:
  std::mutex mtx_;
  SteadyNsFn clock_;
  uint64_t seq_ = 0, run_ = GOLDEN_RATIO;
  uint64_t gen_ = 0; // 0: no window
  int64_t deadline_ = 0;
  uint64_t windowJobs_ = kNoWindowJobs;
};
JobStream &GlobalJobStream();

// Takes the next job from the global compute stream.
JobSpec NextComputeJob(int mode, int maxComplexity = MAX_JOB_COMPLEXITY);
// Sequence numbers handed out since the last ResetVerification.
uint64_t IssuedComputeJobs();

// Stored: waiting for the partner. Unpaired: can never be compared (partner
// aborted or ran another workload, or the job outlived its run).
enum class PairOutcome { Stored, Match, Mismatch, Unpaired };
struct PairPeer {
  int worker = -1;
  int lp = -1;
  uint64_t result = 0;
};

// Pair table (exposed as a class so the self-test can exercise it directly).
// Pending first results are keyed by the full pair id, so a partner that is
// merely delayed (a 500k dynamic-mode spike job, a parked job) is still compared however
// many other pairs complete meanwhile. An entry ends by comparison, by Cancel
// (aborted partner) or, as a last resort, by age once kMaxPending results wait.
class PairTable {
public:
  static constexpr size_t kMaxPending = 1u << 16;
  // `run` identifies the job stream; jobs of any other run are stragglers
  // from before a restart / mode switch and are never compared.
  void Reset(uint64_t run = 0);
  PairOutcome Submit(uint32_t key, const JobSpec &spec, uint64_t result,
                     int worker, int lp, PairPeer *peer);
  // The job was aborted before producing a result: its partner (finished or
  // still running) can never be compared.
  void Cancel(const JobSpec &spec);
  uint64_t Matched() const { return matched_.load(std::memory_order_relaxed); }
  uint64_t Mismatched() const { return mismatched_.load(std::memory_order_relaxed); }
  uint64_t Unpaired() const { return unpaired_.load(std::memory_order_relaxed); }
  uint64_t Evicted() const { return evicted_.load(std::memory_order_relaxed); }
  size_t Pending();

private:
  struct Slot {
    bool cancelled = false; // tombstone: this pair's other job was aborted
    uint32_t key = 0;
    uint64_t seed = 0;
    int complexity = 0;
    uint64_t result = 0;
    int worker = -1;
    int lp = -1;
  };
  void MakeRoom(); // caller holds mtx_
  std::mutex mtx_;
  uint64_t run_ = 0;
  std::map<uint64_t, Slot> pending_; // pair id -> first result, oldest first
  std::atomic<uint64_t> matched_{0}, mismatched_{0}, unpaired_{0}, evicted_{0};
};

PairTable &GlobalPairTable();

// Records where the two executions of a compared pair ran: on the same physical
// core (SMT siblings) or on different cores. Diagnostic only.
void CountPairPlacement(int lpA, int lpB);

// Resets the job stream, pair table and per-CPU error counters (run start).
void ResetVerification();

enum class ErrorSource { Cpu, Ram, Io };
// Records a detected hardware error (increments g_App.errors, per-source and
// per-logical-CPU counters) and logs `detail` with the load it happened under.
// `always`: a rare report (stalled worker) that the log limit never drops.
void ReportHardwareError(ErrorSource src, int lp, const std::wstring &detail, bool always = false);
// Logs what later runs of a disputed job showed ("decided", "open"); `lp` = CPU
// to blame, -1 = still open. The error itself is counted already.
void LogErrorVerdict(int lp, const std::wstring &line);
// Whether the `n`-th report of a kind (source and logical CPU, verdicts apart)
// gets its own log line: the first 100, then one per hundred, thousand... A badly
// unstable system finds thousands per second, and the log must neither fill the
// drive nor slow the workers down. Counted in reports, not in errors: words that
// were only added up must not use up the lines of the next, different fault.
bool ErrorWorthLogging(uint64_t n);
// A tester of this run could not work (drive full, no free memory...): `why` is
// shown with the results, so that nobody takes the part for tested.
void NoteCoverageGap(ErrorSource src, const std::wstring &why);
struct CoverageGap {
  ErrorSource source = ErrorSource::Io;
  std::wstring why; // the first reason
};
std::vector<CoverageGap> CoverageGaps();
// "Coverage incomplete: ..." per gap, one line each. `untested`: a tester was
// meant to run and checked nothing at all.
std::wstring FormatCoverageGaps(bool *untested = nullptr);
// Clears recorded coverage gaps (self-tests).
void ClearCoverageGaps();
// Adds `count` errors without logging (bulk counts after detailed reports).
void AddHardwareErrors(ErrorSource src, int lp, uint64_t count);
// Moves one CPU error counted without a known culprit (lp -1) to `lp` once a
// later check decided it. Totals stay unchanged.
void AttributeCpuError(int lp);
struct DecompressJobResult;
// CPU to blame for a failed decompression pass on `lp`. -1 when the data itself
// changed while it was stored: the working set is small enough to stay in the
// CPU caches most of the time, so neither RAM nor this core is proven faulty.
int DecompSuspectLp(const DecompressJobResult &r, int lp);

struct VerifyStats {
  uint64_t pairsMatched = 0;
  uint64_t pairsMismatched = 0;
  uint64_t unpaired = 0;
  uint64_t pairsPending = 0;    // first results waiting for their partner
  uint64_t pairsEvicted = 0;    // pending results dropped by age (table full)
  uint64_t pairsSameCore = 0;   // compared pairs whose runs shared a physical core
  uint64_t pairsCrossCore = 0;  // compared pairs run on two different cores
  uint64_t relayChecks = 0;     // single-core jobs repeated on another core (RelayCheck.h)
  uint64_t relayMismatches = 0;
  uint64_t handoffs = 0;        // packets checked after crossing cores (Handoff.h)
  uint64_t handoffBytes = 0;
  uint64_t handoffJobs = 0;     // small jobs repeated by the next core
  uint64_t goldenChecks = 0;
  uint64_t goldenFailures = 0;
  uint64_t decompPasses = 0;
  uint64_t decompFailures = 0;
  uint64_t decompGoldenChecks = 0;
  uint64_t decompBuildNs = 0, decompCopyNs = 0, decompDecodeNs = 0, decompVerifyNs = 0;
  uint64_t cpuErrors = 0;
  uint64_t ramErrors = 0;
  uint64_t ioErrors = 0;
  uint64_t ramBytesVerified = 0;
  uint64_t ioBytesVerified = 0;
  uint64_t computeAborted = 0;  // compute jobs preempted before completion (never verified)
  uint64_t firstErrorMs = 0;    // run time of the first error, 0 = none
};
VerifyStats GetVerifyStats();
void CountGoldenCheck(bool failed);
void CountRelayCheck(bool failed);
void CountHandoff(uint64_t bytes);
void CountHandoffJob();
void CountDecompPasses(const DecompressJobResult &result);
void CountRamVerified(uint64_t bytes);
void CountIoVerified(uint64_t bytes);
void CountComputeAborted();

// "CPU 3 (core 1) x2, CPU 9 (core 4) x1" or empty if no CPU errors.
std::wstring FormatErrorCpus(size_t maxEntries = 6);
// "first error after 83.0 s during Dynamic, phase 9/16 (...)", empty without errors.
std::wstring FormatFirstError();
