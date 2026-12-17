// BenchProof.h - Benchmark-run side of the work proof: records every finished
// benchmark job, cuts the record at the end of the scored window, accumulates
// power readings and writes the verifiable result file.
// Protocol: engine/WorkProof.h, llm-wiki/online-leaderboard.md.
#pragma once
#include "core/Common.h"
#include "engine/Verification.h"
#include "engine/WorkProof.h"

// Realistic sim model of this build ("v5", or "v3" in the comparison build).
const char *BenchSimModel();

// Benchmark workload revision. Bump on ANY change that alters scores or job
// results of the benchmark: job sizes, the job stream, golden inputs or
// intervals, the sim's corpus, passes or code paths. It is part of the result
// file, the proof commitment and the log; the leaderboard accepts only listed
// (version, build label, revision) triples. --self-test pins a fingerprint of
// the workload to each revision (SelfTestBench.cpp, append-only history), so
// a change without a bump fails the tests.
//   1 (2026-11-15): constant 14,000-unit jobs, exact 180 s window, scalar-sim
//                   golden job over every size class (first revision).
constexpr uint32_t kBenchWorkloadRev = 1;

// Challenge for the next run (empty: none). The next ResetVerification takes
// it: the job stream's run seed becomes RunSeedFromChallenge(challenge).
void SetBenchChallenge(const std::string &challenge);
// Consumed by ResetVerification; false when no challenge is pending.
bool TakeBenchChallengeSeed(uint64_t &seed);

// Scored benchmark window on the steady clock, [start, start + seconds).
// Jobs taken at or after the deadline are outside it (JobStream), jobs that
// finish at or after it do not count, and each counted job falls into the
// minute it finished in, so the online score and the minute rates are exact
// however late the watchdog notices the deadline.
struct BenchWindowView {
  uint64_t generation = 0;     // 0: no window
  uint32_t seconds = 0;
  uint64_t startTick = 0;      // GetTick() at the window start (power samples)
  bool closed = false;         // deadline passed
  uint32_t minutesClosed = 0;  // full minutes inside the window that have ended
  uint64_t minuteJobs[3] = {}; // counted jobs by finish minute
  uint64_t counted = 0;        // counted jobs in the window
};
// Rounded jobs/s of a 60 s minute.
inline uint64_t BenchMinuteRate(uint64_t jobs) { return (jobs + 30) / 60; }

// Finished jobs of the current run, indexed by sequence number. One lock per
// finished job (tens of ms of work each): uncontended in practice and far
// below measurement noise. The finish time is read under the lock, so a
// View or Cut that sees the deadline passed also sees every job that
// finished before it.
class BenchRecorder {
public:
  explicit BenchRecorder(SteadyNsFn clock = SteadyNowNs) : clock_(clock) {}
  void Reset(uint64_t runSeed); // new job stream: empty record, no window
  void BeginWindow(uint64_t generation, int64_t startNs, uint32_t seconds, uint64_t startTick);
  // A finished job. True when it counts: this run, not cut, finished before
  // the deadline (or no window is open).
  bool Record(uint64_t run, uint32_t workload, uint64_t seq, uint64_t result);
  BenchWindowView View();
  struct Frozen {
    bool ok = false; // false: window `generation` is not current or already cut
    uint64_t run = 0;
    uint32_t workload = 0;
    bool mixedWorkload = false;
    uint64_t counted = 0;
    std::vector<uint64_t> results;
    std::vector<uint8_t> done;
  };
  // Freezes the record of window `generation` at `jobs` sequence numbers.
  Frozen Cut(uint64_t generation, uint64_t jobs);

private:
  std::mutex mtx_;
  SteadyNsFn clock_;
  uint64_t run_ = 0;
  bool cut_ = false;
  bool haveWorkload_ = false, mixedWorkload_ = false;
  uint32_t workload_ = 0;
  uint64_t gen_ = 0, startTick_ = 0, counted_ = 0;
  int64_t start_ = 0, deadline_ = 0;
  uint32_t seconds_ = 0;
  uint64_t minute_[3] = {};
  std::vector<uint64_t> results_;
  std::vector<uint8_t> done_;
};

// Starts a new record for the job stream `runSeed` (from ResetVerification).
void ProofRecorderReset(uint64_t runSeed);
// Opens the scored window of `seconds` on the job stream and the recorder
// (StartModeWork, right before benchmark jobs start). Returns its generation.
uint64_t BeginBenchWindow(uint32_t seconds);
// Current window state (watchdog).
BenchWindowView BenchWindowNow();
// A finished benchmark job (worker threads; benchmark mode only). True when
// it counts towards the score (finished inside the window).
bool ProofRecord(uint64_t run, uint32_t workload, uint64_t seq, uint64_t result);

// Package power readings inside the scored window (watchdog thread).
struct BenchPowerStats {
  uint64_t samples = 0;
  double wattSum = 0;
  uint64_t mhzSamples = 0;
  double mhzSum = 0;
  double tempMax = -1;
  uint64_t vcoreSamples = 0;
  double vcoreSum = 0;
  void Add(const CpuPowerSample &s);
  double AvgWatts() const { return samples ? wattSum / (double)samples : -1.0; }
};
// "avg 118.3 W, eff 4412 MHz, max 78 C (6 samples)"; "n/a" without readings.
std::wstring FormatPowerStats(const BenchPowerStats &s);

// Recent power readings of the running test, written by the watchdog and read
// by the load patterns (per-phase averages). Thread-safe.
class PowerHistory {
public:
  static constexpr size_t kCapacity = 300; // ~5 minutes at one reading per second
  void Add(const CpuPowerSample &s);
  // Readings taken entirely inside [fromTick, toTick]: a reading covers about
  // the second before its tick, so the first one after a load change is left out.
  BenchPowerStats Between(uint64_t fromTick, uint64_t toTick);

private:
  std::mutex mtx_;
  std::deque<CpuPowerSample> samples_;
};
PowerHistory &GlobalPowerHistory();

struct BenchRunInfo {
  uint64_t generation = 0;     // window being cut (BenchWindowView::generation)
  double durationSec = 0;      // scored window (180 for a complete benchmark)
  bool complete = false;       // full BENCHMARK_DURATION_SEC window
  uint64_t minuteRates[3] = {}; // GUI score inputs (jobs/s per minute)
  uint64_t errors = 0;
  uint32_t threads = 0;        // compute workers at the cut
  BenchPowerStats power;
};

struct BenchResultSummary {
  bool written = false;
  std::wstring path;
  bool proofUsable = false;
  std::string proofProblem; // why the proof cannot verify (empty when usable)
  uint64_t jobs = 0;        // completed jobs in the window
  double onlineScore = 0;   // jobs/s over the window
  double avgWatts = -1;
  std::string commitment;   // hex
  std::wstring hash;        // final SS4 hash (also set as the app's bench hash)
};

// Freezes the record of window `info.generation` (call after its deadline;
// jobs finishing later never counted), builds the commitment and openings,
// writes `ShaderStress-result.json` (working directory) and logs a one-line
// summary. Called once per scored benchmark window; a window restarted in
// the meantime writes nothing.
BenchResultSummary FinishBenchProof(const BenchRunInfo &info);
// The last FinishBenchProof summary of this process (written == false if none).
BenchResultSummary LastBenchResult();
