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

BenchRecorder &Rec() {
  static BenchRecorder r;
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

void BenchRecorder::Reset(uint64_t runSeed) {
  std::lock_guard<std::mutex> lk(mtx_);
  run_ = runSeed;
  cut_ = false;
  haveWorkload_ = mixedWorkload_ = false;
  workload_ = 0;
  gen_ = startTick_ = counted_ = 0;
  start_ = deadline_ = 0;
  seconds_ = 0;
  minute_[0] = minute_[1] = minute_[2] = 0;
  results_.clear();
  done_.clear();
}

void BenchRecorder::BeginWindow(uint64_t generation, int64_t startNs, uint32_t seconds,
                                uint64_t startTick) {
  std::lock_guard<std::mutex> lk(mtx_);
  gen_ = generation;
  start_ = startNs;
  deadline_ = startNs + (int64_t)seconds * 1000000000;
  seconds_ = seconds;
  startTick_ = startTick;
  cut_ = false;
  counted_ = 0;
  minute_[0] = minute_[1] = minute_[2] = 0;
}

bool BenchRecorder::Record(uint64_t run, uint32_t workload, uint64_t seq, uint64_t result) {
  std::lock_guard<std::mutex> lk(mtx_);
  if (cut_ || run != run_) return false; // after the cut, or a straggler of an old run
  if (gen_) {
    const int64_t now = clock_();
    if (now >= deadline_) return false; // finished after the window
    const int64_t minute = (now - start_) / 60000000000;
    if (minute >= 0 && minute < 3) minute_[minute]++;
  }
  if (!haveWorkload_) {
    haveWorkload_ = true;
    workload_ = workload;
  } else if (workload != workload_) {
    mixedWorkload_ = true;
  }
  if (seq >= results_.size()) {
    // Sequence numbers arrive nearly in order; grow geometrically.
    const size_t want = std::max<size_t>((size_t)seq + 1, results_.size() * 2);
    results_.resize(want, 0);
    done_.resize(want, 0);
  }
  results_[seq] = result;
  if (!done_[seq]) ++counted_;
  done_[seq] = 1;
  return true;
}

BenchWindowView BenchRecorder::View() {
  std::lock_guard<std::mutex> lk(mtx_);
  BenchWindowView v;
  v.generation = gen_;
  if (!gen_) return v;
  const int64_t now = clock_();
  v.seconds = seconds_;
  v.startTick = startTick_;
  v.closed = now >= deadline_;
  for (uint32_t k = 0; k < 3; ++k) {
    v.minuteJobs[k] = minute_[k];
    if (60 * (k + 1) <= seconds_ && now >= start_ + (int64_t)(k + 1) * 60000000000)
      v.minutesClosed = k + 1;
  }
  v.counted = counted_;
  return v;
}

BenchRecorder::Frozen BenchRecorder::Cut(uint64_t generation, uint64_t jobs) {
  std::lock_guard<std::mutex> lk(mtx_);
  Frozen f;
  if (!gen_ || generation != gen_ || cut_) return f;
  cut_ = true;
  f.ok = true;
  f.run = run_;
  f.workload = workload_;
  f.mixedWorkload = mixedWorkload_;
  f.counted = counted_;
  // The record is frozen: the caller hashes outside the lock (workers still
  // finishing their last job only check the cut flag).
  f.results = std::move(results_);
  f.done = std::move(done_);
  results_.clear();
  done_.clear();
  f.results.resize((size_t)jobs, 0);
  f.done.resize((size_t)jobs, 0);
  return f;
}

void ProofRecorderReset(uint64_t runSeed) { Rec().Reset(runSeed); }

uint64_t BeginBenchWindow(uint32_t seconds) {
  static std::atomic<uint64_t> s_generation{0};
  const uint64_t gen = s_generation.fetch_add(1, std::memory_order_relaxed) + 1;
  const int64_t start = SteadyNowNs();
  Rec().BeginWindow(gen, start, seconds, GetTick());
  GlobalJobStream().BeginWindow(gen, start + (int64_t)seconds * 1000000000);
  g_App.Log(L"Benchmark window: " + std::to_wstring(seconds) + L" s on the steady clock (window " +
            std::to_wstring(gen) + L", run seed " + FmtHex64(GlobalJobStream().RunSeed()) +
            L"); jobs count only when they finish inside it");
  return gen;
}

BenchWindowView BenchWindowNow() { return Rec().View(); }

bool ProofRecord(uint64_t run, uint32_t workload, uint64_t seq, uint64_t result) {
  return Rec().Record(run, workload, seq, result);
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

std::wstring FormatPowerStats(const BenchPowerStats &s) {
  if (!s.samples) return L"n/a";
  std::wstring out = L"avg " + FmtFixed(s.AvgWatts(), 1) + L" W";
  if (s.mhzSamples) out += L", eff " + FmtFixed(s.mhzSum / (double)s.mhzSamples, 0) + L" MHz";
  if (s.tempMax > 0) out += L", max " + FmtFixed(s.tempMax, 0) + L" C";
  return out + L" (" + std::to_wstring(s.samples) + L" samples)";
}

void PowerHistory::Add(const CpuPowerSample &s) {
  std::lock_guard<std::mutex> lk(mtx_);
  if (samples_.size() >= kCapacity) samples_.pop_front();
  samples_.push_back(s);
}

BenchPowerStats PowerHistory::Between(uint64_t fromTick, uint64_t toTick) {
  std::lock_guard<std::mutex> lk(mtx_);
  BenchPowerStats stats;
  for (const CpuPowerSample &s : samples_)
    if (s.tick >= fromTick + 1000 && s.tick <= toTick) stats.Add(s);
  return stats;
}

PowerHistory &GlobalPowerHistory() {
  static PowerHistory history;
  return history;
}

BenchResultSummary FinishBenchProof(const BenchRunInfo &info) {
  BenchResultSummary sum;
  ProofCommitment c;
  ProofTree tree;
  std::string problem;
  // Jobs of the window: the sequence numbers started before the deadline.
  // Every job that finished before it is recorded (finish times are read
  // under the recorder lock); started but unfinished ones become holes.
  const uint64_t windowJobs = GlobalJobStream().CloseWindow(info.generation);
  BenchRecorder::Frozen rec;
  if (windowJobs != kNoWindowJobs) rec = Rec().Cut(info.generation, windowJobs);
  if (!rec.ok) {
    g_App.Log(L"Proof: window " + std::to_wstring(info.generation) +
              L" was restarted or already cut before the result was written; no result file");
    return sum;
  }
  c.jobs = windowJobs;
  c.runSeed = rec.run;
  c.workload = rec.workload;
  c.workloadRev = kBenchWorkloadRev;
  c.threads = info.threads;
  if (rec.mixedWorkload) problem = "workload changed during the run";
  std::vector<uint64_t> &results = rec.results;
  std::vector<uint8_t> &done = rec.done;
  for (uint64_t i = 0; i < c.jobs; ++i)
    if (!done[i]) c.holes.push_back(i);
  if (c.Completed() != rec.counted) // a counted job outside the window range: a stream bug
    g_App.Log(L"Proof WARNING: " + std::to_wstring(rec.counted) + L" counted jobs but " +
              std::to_wstring(c.Completed()) + L" inside the window range of " +
              std::to_wstring(c.jobs));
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
  j << "{\n  \"format\": \"shaderstress-result\",\n  \"formatVersion\": " << kProofFormat << ",\n";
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
    << ",\n    \"workloadRev\": " << c.workloadRev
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
            L" | workload rev " + std::to_wstring(c.workloadRev) +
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
