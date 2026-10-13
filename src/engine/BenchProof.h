// BenchProof.h - Benchmark-run side of the work proof: records every finished
// benchmark job, cuts the record at the end of the scored window, accumulates
// power readings and writes the verifiable result file.
// Protocol: engine/WorkProof.h, llm-wiki/online-leaderboard.md.
#pragma once
#include "core/Common.h"
#include "engine/WorkProof.h"

// Realistic sim model of this build ("v5", or "v3" in the comparison build).
const char *BenchSimModel();

// Challenge for the next run (empty: none). The next ResetVerification takes
// it: the job stream's run seed becomes RunSeedFromChallenge(challenge).
void SetBenchChallenge(const std::string &challenge);
// Consumed by ResetVerification; false when no challenge is pending.
bool TakeBenchChallengeSeed(uint64_t &seed);

// Starts a new record for the job stream `runSeed` (from ResetVerification).
void ProofRecorderReset(uint64_t runSeed);
// A finished, counted benchmark job (worker threads; benchmark mode only).
void ProofRecord(uint64_t run, uint32_t workload, uint64_t seq, uint64_t result);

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

struct BenchRunInfo {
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

// Freezes the record (jobs finishing later are ignored), builds the commitment
// and openings, writes `ShaderStress-result.json` (working directory) and logs
// a one-line summary. Called once per scored benchmark window.
BenchResultSummary FinishBenchProof(const BenchRunInfo &info);
// The last FinishBenchProof summary of this process (written == false if none).
BenchResultSummary LastBenchResult();
