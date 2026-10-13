// BenchProof.cpp - Benchmark job recorder, power accumulation and the
// verifiable result file (see BenchProof.h).
#include "engine/BenchProof.h"
#include "core/Json.h"
#include "engine/Verification.h"
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <sstream>

#ifndef SHADERSTRESS_BUILD_LABEL
#define SHADERSTRESS_BUILD_LABEL "unknown"
#endif

namespace {
std::mutex s_lastMtx;
BenchResultSummary s_last;

std::mutex s_challengeMtx;
std::string s_challenge;     // pending for the next run
std::string s_runChallenge;  // the current run's challenge (result file)

// Finished jobs of the current run, indexed by sequence number. One lock per
// finished job (tens of ms of work each): uncontended in practice and far
// below measurement noise.
struct Recorder {
  std::mutex mtx;
  uint64_t run = 0;
  bool cut = false;
  bool haveWorkload = false;
  uint32_t workload = 0;
  bool mixedWorkload = false;
  std::vector<uint64_t> results;
  std::vector<uint8_t> done;
};
Recorder &Rec() {
  static Recorder r;
  return r;
}

const char *WorkloadKey(uint32_t w) {
  switch (w) {
  case WL_SCALAR: return "scalar";
  case WL_AVX2: return "avx2";
  case WL_AVX512: return "avx512";
  case WL_SCALAR_SIM: return "scalar-sim";
  default: return "unknown";
  }
}

const char *OsKey() {
#ifdef PLATFORM_WINDOWS
  return "windows";
#elif defined(PLATFORM_LINUX)
  return "linux";
#elif defined(PLATFORM_MACOS)
  return "macos";
#else
  return "other";
#endif
}

// Locale-independent fixed-point number (the process runs setlocale(LC_ALL, "")).
std::string Fixed(double v, int decimals) {
  std::ostringstream o;
  o.imbue(std::locale::classic());
  o << std::fixed << std::setprecision(decimals) << v;
  return o.str();
}

std::string HexDigest(const Sha256Digest &d) { return JsonQuote(DigestHex(d)); }
} // namespace

const char *BenchSimModel() {
#ifdef SHADERSTRESS_REALISTIC_V3
  return "v3";
#else
  return "v5";
#endif
}

void SetBenchChallenge(const std::string &challenge) {
  std::lock_guard<std::mutex> lk(s_challengeMtx);
  s_challenge = challenge;
}

bool TakeBenchChallengeSeed(uint64_t &seed) {
  std::lock_guard<std::mutex> lk(s_challengeMtx);
  s_runChallenge = s_challenge; // one challenge, one run
  s_challenge.clear();
  if (s_runChallenge.empty()) return false;
  seed = RunSeedFromChallenge(s_runChallenge);
  return true;
}

void ProofRecorderReset(uint64_t runSeed) {
  Recorder &r = Rec();
  std::lock_guard<std::mutex> lk(r.mtx);
  r.run = runSeed;
  r.cut = false;
  r.haveWorkload = false;
  r.workload = 0;
  r.mixedWorkload = false;
  r.results.clear();
  r.done.clear();
}

void ProofRecord(uint64_t run, uint32_t workload, uint64_t seq, uint64_t result) {
  Recorder &r = Rec();
  std::lock_guard<std::mutex> lk(r.mtx);
  if (r.cut || run != r.run) return; // after the window, or a straggler of an old run
  if (!r.haveWorkload) {
    r.haveWorkload = true;
    r.workload = workload;
  } else if (workload != r.workload) {
    r.mixedWorkload = true;
  }
  if (seq >= r.results.size()) {
    // Sequence numbers arrive nearly in order; grow geometrically.
    const size_t want = std::max<size_t>((size_t)seq + 1, r.results.size() * 2);
    r.results.resize(want, 0);
    r.done.resize(want, 0);
  }
  r.results[seq] = result;
  r.done[seq] = 1;
}

void BenchPowerStats::Add(const CpuPowerSample &s) {
  if (s.watts <= 0) return;
  ++samples;
  wattSum += s.watts;
  if (s.effMhz > 0) {
    ++mhzSamples;
    mhzSum += s.effMhz;
  }
  if (s.tempC > tempMax) tempMax = s.tempC;
  if (s.vcore > 0) {
    ++vcoreSamples;
    vcoreSum += s.vcore;
  }
}

BenchResultSummary FinishBenchProof(const BenchRunInfo &info) {
  BenchResultSummary sum;
  ProofCommitment c;
  ProofTree tree;
  std::string problem;
  std::vector<uint64_t> results;
  std::vector<uint8_t> done;
  {
    Recorder &r = Rec();
    std::lock_guard<std::mutex> lk(r.mtx);
    r.cut = true;
    // Read under the recorder lock: every job recorded so far took its
    // sequence number earlier; any job below this count that records later
    // was still running at the cut and becomes a hole.
    c.jobs = IssuedComputeJobs();
    c.runSeed = r.run;
    c.workload = r.workload;
    c.threads = info.threads;
    // The record is frozen: take it and hash outside the lock (workers still
    // finishing their last job only check the cut flag).
    results = std::move(r.results);
    done = std::move(r.done);
    r.results.clear();
    r.done.clear();
    if (r.mixedWorkload) problem = "workload changed during the run";
  }
  results.resize((size_t)c.jobs, 0);
  done.resize((size_t)c.jobs, 0);
  for (uint64_t i = 0; i < c.jobs; ++i)
    if (!done[i]) c.holes.push_back(i);
  tree.Build(results, done);
  c.treeRoot = tree.Root();
  if (problem.empty()) problem = CheckProofShape(c);
  const Sha256Digest commitment = CommitmentDigest(c);
  const Sha256Digest randomness = LocalProofRandomness(commitment);
  const std::vector<ProofOpening> openings =
      OpenProof(tree, ProofSampleIndices(randomness, c.jobs, kProofSamples));

  std::string challenge;
  {
    std::lock_guard<std::mutex> lk(s_challengeMtx);
    challenge = s_runChallenge;
  }
  sum.proofUsable = problem.empty();
  sum.proofProblem = problem;
  sum.jobs = c.Completed();
  sum.onlineScore = info.durationSec > 0 ? (double)sum.jobs / info.durationSec : 0.0;
  sum.avgWatts = info.power.AvgWatts();
  sum.commitment = DigestHex(commitment);
  BenchHashInput hin;
  hin.r0 = info.minuteRates[0];
  hin.r1 = info.minuteRates[1];
  hin.r2 = info.minuteRates[2];
  hin.onlineScore = sum.onlineScore;
  hin.avgWatts = sum.avgWatts;
  hin.complete = info.complete;
  hin.challenge = !challenge.empty();
  sum.hash = GenerateBenchmarkHash(hin);
  g_App.SetBenchHash(sum.hash);

  const BenchPowerStats &p = info.power;
  std::ostringstream j;
  j.imbue(std::locale::classic());
  j << "{\n  \"format\": \"shaderstress-result\",\n  \"formatVersion\": 1,\n";
  j << "  \"app\": {\"version\": " << JsonQuote(ToNarrow(APP_VERSION))
    << ", \"build\": " << JsonQuote(SHADERSTRESS_BUILD_LABEL) << ", \"os\": " << JsonQuote(OsKey())
    << ", \"arch\": " << JsonQuote(ToNarrow(GetArchName())) << ", \"simModel\": "
    << JsonQuote(BenchSimModel()) << "},\n";
  j << "  \"cpu\": {\"brand\": " << JsonQuote(ToNarrow(g_Cpu.brand))
    << ", \"logicalCpus\": " << std::thread::hardware_concurrency()
    << ", \"computeThreads\": " << info.threads << "},\n";
  j << "  \"benchmark\": {\"workload\": " << JsonQuote(WorkloadKey(c.workload))
    << ", \"durationSec\": " << Fixed(info.durationSec, 3)
    << ", \"complete\": " << (info.complete ? "true" : "false") << ", \"minuteRates\": ["
    << info.minuteRates[0] << ", " << info.minuteRates[1] << ", " << info.minuteRates[2]
    << "], \"jobs\": " << sum.jobs << ", \"onlineScore\": " << Fixed(sum.onlineScore, 3)
    << ", \"errors\": " << info.errors << ", \"hash\": " << JsonQuote(ToNarrow(sum.hash))
    << "},\n";
  j << "  \"power\": {\"samples\": " << p.samples;
  if (p.samples) {
    j << ", \"avgWatts\": " << Fixed(p.AvgWatts(), 2)
      << ", \"efficiency\": " << Fixed(sum.onlineScore / p.AvgWatts(), 4);
    if (p.mhzSamples) j << ", \"avgEffMhz\": " << Fixed(p.mhzSum / (double)p.mhzSamples, 0);
    if (p.tempMax > 0) j << ", \"maxTempC\": " << Fixed(p.tempMax, 1);
    if (p.vcoreSamples) j << ", \"avgVcore\": " << Fixed(p.vcoreSum / (double)p.vcoreSamples, 4);
  }
  j << "},\n";
  j << "  \"proof\": {\n    \"challenge\": "
    << (challenge.empty() ? std::string("null") : JsonQuote(challenge))
    << ",\n    \"runSeed\": " << JsonHex64(c.runSeed) << ",\n    \"workload\": " << c.workload
    << ",\n    \"threads\": " << c.threads << ",\n    \"jobs\": " << c.jobs
    << ",\n    \"holes\": [";
  for (size_t i = 0; i < c.holes.size(); ++i) j << (i ? ", " : "") << c.holes[i];
  j << "],\n    \"root\": " << HexDigest(c.treeRoot) << ",\n    \"commitment\": "
    << HexDigest(commitment) << ",\n    \"problem\": "
    << (problem.empty() ? std::string("null") : JsonQuote(problem))
    << ",\n    \"randomness\": {\"source\": \"local\", \"value\": " << HexDigest(randomness)
    << "},\n    \"openings\": [";
  for (size_t i = 0; i < openings.size(); ++i) {
    const ProofOpening &o = openings[i];
    j << (i ? ",\n      " : "\n      ") << "{\"seq\": " << o.leaf.seq
      << ", \"done\": " << (o.leaf.done ? "true" : "false") << ", \"result\": "
      << JsonHex64(o.leaf.result) << ", \"path\": [";
    for (size_t k = 0; k < o.path.size(); ++k) j << (k ? "," : "") << HexDigest(o.path[k]);
    j << "]}";
  }
  j << "\n    ]\n  }\n}\n";

  sum.path = L"ShaderStress-result.json";
  std::ofstream f(ToNarrow(sum.path), std::ios::binary | std::ios::trunc);
  if (f) {
    const std::string text = j.str();
    f.write(text.data(), (std::streamsize)text.size());
    sum.written = (bool)f;
  }
  g_App.Log(L"Proof: " + std::to_wstring(sum.jobs) + L" jobs (" + std::to_wstring(c.jobs) +
            L" issued, " + std::to_wstring(c.holes.size()) + L" unfinished) over " +
            ToWide(Fixed(info.durationSec, 1)) + L" s = " + ToWide(Fixed(sum.onlineScore, 2)) +
            L" jobs/s | power " +
            (p.samples ? ToWide(Fixed(p.AvgWatts(), 1)) + L" W (" + std::to_wstring(p.samples) +
                             L" samples)"
                       : std::wstring(L"n/a")) +
            L" | challenge " + (challenge.empty() ? L"none (local only)" : L"set") +
            L" | commitment " + ToWide(sum.commitment.substr(0, 16)) + L" | " +
            (problem.empty() ? L"proof OK" : L"proof UNUSABLE: " + ToWide(problem)) + L" | " +
            (sum.written ? L"written to " + sum.path : L"result file write FAILED"));
  std::lock_guard<std::mutex> lk(s_lastMtx);
  s_last = sum;
  return sum;
}

BenchResultSummary LastBenchResult() {
  std::lock_guard<std::mutex> lk(s_lastMtx);
  return s_last;
}
