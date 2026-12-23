// Verification.cpp - Redundant job verification and hardware-error accounting
#include "engine/Verification.h"
#include "core/RunJournal.h"
#include "core/Topology.h"
#include "core/WheaMonitor.h"
#include "engine/BenchProof.h"
#include "engine/RelayCheck.h"
#include "workloads/Decompress.h"
#include <map>

namespace {
std::atomic<uint64_t> s_goldenChecks{0}, s_goldenFailures{0};
std::atomic<uint64_t> s_relayChecks{0}, s_relayMismatches{0};
std::atomic<uint64_t> s_handoffs{0}, s_handoffBytes{0}, s_handoffJobs{0};
std::atomic<uint64_t> s_pairsSameCore{0}, s_pairsCrossCore{0};
std::atomic<uint64_t> s_decompPasses{0}, s_decompFailures{0};
std::atomic<uint64_t> s_decompGolden{0};
std::atomic<uint64_t> s_decompBuildNs{0}, s_decompCopyNs{0}, s_decompDecodeNs{0}, s_decompVerifyNs{0};
std::atomic<uint64_t> s_cpuErrors{0}, s_ramErrors{0}, s_ioErrors{0};
std::atomic<uint64_t> s_ramBytes{0}, s_ioBytes{0};
std::atomic<uint64_t> s_computeAborted{0};

std::atomic<uint64_t> s_runStartTick{0}, s_firstErrorMs{0};
std::mutex s_firstErrorMtx;
std::wstring s_firstErrorContext;

std::mutex s_gapMtx;
std::vector<CoverageGap> s_gaps;

std::mutex s_lpErrMtx;
std::map<int, uint64_t> s_lpErrors; // lp -> count (lp -1 = unknown)

// Reports offered to the log per kind: error source or verdict, and logical CPU.
constexpr int kVerdictLine = 100;
std::mutex s_reportMtx;
std::map<std::pair<int, int>, uint64_t> s_reports;

void LogLimited(int kind, int lp, const std::wstring &line, bool always) {
  uint64_t n;
  {
    std::lock_guard<std::mutex> lk(s_reportMtx);
    n = ++s_reports[{kind, lp}];
  }
  if (!always && !ErrorWorthLogging(n)) return;
  g_App.Log(line + (n >= 100 ? L" [report " + std::to_wstring(n) + L" of this kind; from here on only some are listed]"
                             : L""));
}
} // namespace

int ComplexityForPair(uint64_t pairId, uint64_t runSeed, int mode) {
  if (mode == MODE_STEADY || mode == MODE_CORE_CYCLE)
    return 12000;
  if (mode == MODE_BENCHMARK) // scored jobs: all the same size (Common.h)
    return BENCH_JOB_COMPLEXITY;
  // Dynamic mode: shader-compile-like distribution, mostly 5k-15k with
  // occasional large spikes (1/16 up to +100k, 1/256 up to +400k), capped at 500k.
  uint64_t r = Mix64(runSeed ^ (pairId * 0xD1B54A32D192ED03ull));
  int complexity = 5000 + (int)(r % 10000);
  if ((r & 0xF) == 0)
    complexity = std::min(complexity + (int)((r >> 8) % 100000), 500000);
  if ((r & 0xFF) == 0)
    complexity = std::min(complexity + (int)((r >> 16) % 400000), 500000);
  return complexity;
}

int MaxJobComplexity(int mode, int activeComputeWorkers) {
  return mode == MODE_DYNAMIC && activeComputeWorkers <= 2 ? LIGHT_LOAD_MAX_COMPLEXITY
                                                            : MAX_JOB_COMPLEXITY;
}

uint64_t SeedForPair(uint64_t pairId, uint64_t runSeed) {
  return runSeed + pairId * GOLDEN_RATIO;
}

int64_t SteadyNowNs() {
  return (int64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void JobStream::Reset(uint64_t runSeed) {
  std::lock_guard<std::mutex> lk(mtx_);
  seq_ = 0;
  run_ = runSeed;
  gen_ = 0;
  deadline_ = 0;
  windowJobs_ = kNoWindowJobs;
}

void JobStream::BeginWindow(uint64_t generation, int64_t deadlineNs) {
  std::lock_guard<std::mutex> lk(mtx_);
  gen_ = generation;
  deadline_ = deadlineNs;
  windowJobs_ = kNoWindowJobs;
}

JobSpec JobStream::Take(int mode, int maxComplexity) {
  JobSpec s;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    s.seq = seq_++;
    s.run = run_;
    // The clock is read only while the window is open (one read per job).
    if (gen_ && windowJobs_ == kNoWindowJobs && clock_() >= deadline_) windowJobs_ = s.seq;
  }
  s.pairId = s.seq >> 1;
  s.seed = SeedForPair(s.pairId, s.run);
  // Halves of a pair taken under different limits differ in complexity and are
  // counted as unpaired, never compared.
  s.complexity = std::min(ComplexityForPair(s.pairId, s.run, mode), maxComplexity);
  return s;
}

uint64_t JobStream::Issued() {
  std::lock_guard<std::mutex> lk(mtx_);
  return seq_;
}

uint64_t JobStream::RunSeed() {
  std::lock_guard<std::mutex> lk(mtx_);
  return run_;
}

uint64_t JobStream::CloseWindow(uint64_t generation) {
  std::lock_guard<std::mutex> lk(mtx_);
  if (!gen_ || generation != gen_) return kNoWindowJobs;
  if (windowJobs_ == kNoWindowJobs) windowJobs_ = seq_; // no take since the deadline
  return windowJobs_;
}

JobStream &GlobalJobStream() {
  static JobStream stream;
  return stream;
}

JobSpec NextComputeJob(int mode, int maxComplexity) {
  return GlobalJobStream().Take(mode, maxComplexity);
}

uint64_t IssuedComputeJobs() { return GlobalJobStream().Issued(); }

void PairTable::MakeRoom() {
  if (pending_.size() < kMaxPending) return;
  // Only reached when ~65k first results wait at once (orders of magnitude
  // more than workers x jobs in flight): the oldest pair lost its partner.
  if (!pending_.begin()->second.cancelled) unpaired_.fetch_add(1, std::memory_order_relaxed);
  evicted_.fetch_add(1, std::memory_order_relaxed);
  pending_.erase(pending_.begin());
}

PairOutcome PairTable::Submit(uint32_t key, const JobSpec &spec, uint64_t result,
                              int worker, int lp, PairPeer *peer) {
  std::lock_guard<std::mutex> lk(mtx_);
  // A job still running across a run restart / mode switch (job stream
  // reset) can carry a reused pair id: never compare it with the new run.
  if (spec.run != run_) {
    unpaired_.fetch_add(1, std::memory_order_relaxed);
    return PairOutcome::Unpaired;
  }
  auto it = pending_.find(spec.pairId);
  if (it == pending_.end()) {
    MakeRoom();
    Slot &s = pending_[spec.pairId];
    s.key = key;
    s.seed = spec.seed;
    s.complexity = spec.complexity;
    s.result = result;
    s.worker = worker;
    s.lp = lp;
    return PairOutcome::Stored;
  }
  const Slot s = it->second;
  pending_.erase(it);
  // The full job identity must match: an ISA switch between the two
  // executions computes a different problem. Both results are final, so
  // neither can pair any more.
  if (s.cancelled || s.key != key || s.seed != spec.seed || s.complexity != spec.complexity) {
    unpaired_.fetch_add(s.cancelled ? 1 : 2, std::memory_order_relaxed);
    return PairOutcome::Unpaired;
  }
  if (peer) {
    peer->worker = s.worker;
    peer->lp = s.lp;
    peer->result = s.result;
  }
  if (s.result == result) {
    matched_.fetch_add(1, std::memory_order_relaxed);
    return PairOutcome::Match;
  }
  mismatched_.fetch_add(1, std::memory_order_relaxed);
  return PairOutcome::Mismatch;
}

void PairTable::Cancel(const JobSpec &spec) {
  std::lock_guard<std::mutex> lk(mtx_);
  if (spec.run != run_) return;
  auto it = pending_.find(spec.pairId);
  if (it != pending_.end()) { // partner finished first: it stays unverified
    if (!it->second.cancelled) unpaired_.fetch_add(1, std::memory_order_relaxed);
    pending_.erase(it);
    return;
  }
  MakeRoom(); // partner still running (or never started): it finds a tombstone
  pending_[spec.pairId].cancelled = true;
}

size_t PairTable::Pending() {
  std::lock_guard<std::mutex> lk(mtx_);
  return pending_.size();
}

void PairTable::Reset(uint64_t run) {
  std::lock_guard<std::mutex> lk(mtx_);
  run_ = run;
  pending_.clear();
  matched_ = 0;
  mismatched_ = 0;
  unpaired_ = 0;
  evicted_ = 0;
}

PairTable &GlobalPairTable() {
  static PairTable table;
  return table;
}

void CountPairPlacement(int lpA, int lpB) {
  const int coreA = CoreOfLp(lpA), coreB = CoreOfLp(lpB);
  if (coreA < 0 || coreB < 0) return; // unknown placement (no pinning)
  (coreA == coreB ? s_pairsSameCore : s_pairsCrossCore)
      .fetch_add(1, std::memory_order_relaxed);
}

void ResetVerification() {
  uint64_t t = (uint64_t)std::chrono::steady_clock::now().time_since_epoch().count();
  uint64_t seed = Mix64(t ^ 0xD6E8FEB86659FD93ull);
  if (!seed) seed = GOLDEN_RATIO;
  uint64_t challengeSeed = 0;
  const bool fromChallenge = TakeBenchChallengeSeed(challengeSeed);
  if (fromChallenge) seed = challengeSeed;
  // Recorder and table first: an old-stream job finishing in between is a
  // straggler, and a job taken from the new stream finds both on the new run.
  ProofRecorderReset(seed);
  GlobalPairTable().Reset(seed);
  GlobalJobStream().Reset(seed);
  GlobalRelayTable().Reset();
  ResetWheaCounts();
  g_App.Log(L"Job stream: run seed " + FmtHex64(seed) +
            (fromChallenge ? L" (from benchmark challenge)" : L""));
  s_goldenChecks = 0;
  s_relayChecks = s_relayMismatches = 0;
  s_handoffs = s_handoffBytes = s_handoffJobs = 0;
  s_pairsSameCore = 0;
  s_pairsCrossCore = 0;
  s_goldenFailures = 0;
  s_decompPasses = 0;
  s_decompFailures = 0;
  s_decompGolden = 0;
  s_decompBuildNs = s_decompCopyNs = s_decompDecodeNs = s_decompVerifyNs = 0;
  s_cpuErrors = 0;
  s_ramErrors = 0;
  s_ioErrors = 0;
  s_ramBytes = 0;
  s_ioBytes = 0;
  s_computeAborted = 0;
  s_runStartTick = GetTick();
  {
    std::lock_guard<std::mutex> lk(s_gapMtx);
    s_gaps.clear();
  }
  {
    std::lock_guard<std::mutex> lk(s_firstErrorMtx);
    s_firstErrorMs = 0;
    s_firstErrorContext.clear();
  }
  {
    std::lock_guard<std::mutex> lk(s_lpErrMtx);
    s_lpErrors.clear();
  }
  {
    std::lock_guard<std::mutex> lk(s_reportMtx);
    s_reports.clear();
  }
  g_App.Log(L"Verification reset: run seed " + FmtHex64(GlobalJobStream().RunSeed()));
  if (!g_Golden.startupFault.empty())
    ReportHardwareError(ErrorSource::Cpu, -1,
                        L"reference jobs at program start gave wrong results (" + g_Golden.startupFault + L")");
}

void AddHardwareErrors(ErrorSource src, int lp, uint64_t count) {
  if (count == 0) return;
  g_App.errors.fetch_add(count, std::memory_order_relaxed);
  if (!s_firstErrorMs.load(std::memory_order_relaxed)) {
    std::lock_guard<std::mutex> lk(s_firstErrorMtx);
    if (!s_firstErrorMs.load()) {
      s_firstErrorContext = RunContextText();
      s_firstErrorMs = std::max<uint64_t>(1, GetTick() - s_runStartTick.load());
    }
  }
  switch (src) {
  case ErrorSource::Cpu:
    s_cpuErrors.fetch_add(count, std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> lk(s_lpErrMtx);
      s_lpErrors[lp] += count;
    }
    break;
  case ErrorSource::Ram:
    s_ramErrors.fetch_add(count, std::memory_order_relaxed);
    break;
  case ErrorSource::Io:
    s_ioErrors.fetch_add(count, std::memory_order_relaxed);
    break;
  }
}

void AttributeCpuError(int lp) {
  std::lock_guard<std::mutex> lk(s_lpErrMtx);
  const auto unknown = s_lpErrors.find(-1);
  if (unknown == s_lpErrors.end()) return; // its run ended meanwhile
  if (--unknown->second == 0) s_lpErrors.erase(unknown);
  ++s_lpErrors[lp];
}

int DecompSuspectLp(const DecompressJobResult &r, int lp) {
  const bool stored = r.firstFault == DecompFault::CompressedCorrupt || r.firstFault == DecompFault::HistoryCorrupt ||
                      r.referenceCorrupt;
  return stored ? -1 : lp;
}

bool ErrorWorthLogging(uint64_t n) {
  uint64_t step = 1;
  while (step <= n / 1000) step *= 10;
  return n <= 100 || n % (step * 100) == 0;
}

void ReportHardwareError(ErrorSource src, int lp, const std::wstring &detail, bool always) {
  AddHardwareErrors(src, lp, 1);
  const wchar_t *tag = src == ErrorSource::Cpu ? L"CPU" : src == ErrorSource::Ram ? L"RAM" : L"I/O";
  const std::wstring context = RunContextText();
  LogLimited((int)src, lp, std::wstring(tag) + L" ERROR: " + detail + (context.empty() ? L"" : L" [during " + context + L"]"),
             always);
}

void LogErrorVerdict(int lp, const std::wstring &line) { LogLimited(kVerdictLine, lp, line, false); }

void ClearCoverageGaps() {
  std::lock_guard<std::mutex> lk(s_gapMtx);
  s_gaps.clear();
}

void NoteCoverageGap(ErrorSource src, const std::wstring &why) {
  std::lock_guard<std::mutex> lk(s_gapMtx);
  for (const CoverageGap &g : s_gaps)
    if (g.source == src) return;
  s_gaps.push_back({src, why});
}

std::vector<CoverageGap> CoverageGaps() {
  std::lock_guard<std::mutex> lk(s_gapMtx);
  return s_gaps;
}

std::wstring FormatCoverageGaps(bool *untested) {
  std::wstring text;
  for (const CoverageGap &g : CoverageGaps()) {
    const uint64_t checked = g.source == ErrorSource::Ram ? s_ramBytes.load() : s_ioBytes.load();
    if (untested && !checked) *untested = true;
    text += std::wstring(text.empty() ? L"" : L"\n") + L"Coverage incomplete: " +
            (g.source == ErrorSource::Ram ? L"RAM" : L"storage") +
            (checked ? L" only partly tested (" : L" NOT tested (") + g.why + L")";
  }
  return text;
}

std::wstring FormatFirstError() {
  std::lock_guard<std::mutex> lk(s_firstErrorMtx);
  const uint64_t ms = s_firstErrorMs.load();
  if (!ms) return std::wstring();
  return L"first error after " + FmtFixed((double)ms / 1000.0, 1) + L" s" +
         (s_firstErrorContext.empty() ? L"" : L" during " + s_firstErrorContext);
}

VerifyStats GetVerifyStats() {
  VerifyStats v;
  PairTable &t = GlobalPairTable();
  v.pairsMatched = t.Matched();
  v.pairsMismatched = t.Mismatched();
  v.unpaired = t.Unpaired();
  v.pairsPending = t.Pending();
  v.pairsEvicted = t.Evicted();
  v.pairsSameCore = s_pairsSameCore.load(std::memory_order_relaxed);
  v.pairsCrossCore = s_pairsCrossCore.load(std::memory_order_relaxed);
  v.relayChecks = s_relayChecks.load(std::memory_order_relaxed);
  v.relayMismatches = s_relayMismatches.load(std::memory_order_relaxed);
  v.handoffs = s_handoffs.load(std::memory_order_relaxed);
  v.handoffBytes = s_handoffBytes.load(std::memory_order_relaxed);
  v.handoffJobs = s_handoffJobs.load(std::memory_order_relaxed);
  v.goldenChecks = s_goldenChecks.load(std::memory_order_relaxed);
  v.goldenFailures = s_goldenFailures.load(std::memory_order_relaxed);
  v.decompPasses = s_decompPasses.load(std::memory_order_relaxed);
  v.decompFailures = s_decompFailures.load(std::memory_order_relaxed);
  v.decompGoldenChecks = s_decompGolden.load(std::memory_order_relaxed);
  v.decompBuildNs = s_decompBuildNs.load(std::memory_order_relaxed);
  v.decompCopyNs = s_decompCopyNs.load(std::memory_order_relaxed);
  v.decompDecodeNs = s_decompDecodeNs.load(std::memory_order_relaxed);
  v.decompVerifyNs = s_decompVerifyNs.load(std::memory_order_relaxed);
  v.cpuErrors = s_cpuErrors.load(std::memory_order_relaxed);
  v.ramErrors = s_ramErrors.load(std::memory_order_relaxed);
  v.ioErrors = s_ioErrors.load(std::memory_order_relaxed);
  v.ramBytesVerified = s_ramBytes.load(std::memory_order_relaxed);
  v.ioBytesVerified = s_ioBytes.load(std::memory_order_relaxed);
  v.computeAborted = s_computeAborted.load(std::memory_order_relaxed);
  v.firstErrorMs = s_firstErrorMs.load(std::memory_order_relaxed);
  return v;
}

void CountComputeAborted() { s_computeAborted.fetch_add(1, std::memory_order_relaxed); }

void CountGoldenCheck(bool failed) {
  s_goldenChecks.fetch_add(1, std::memory_order_relaxed);
  if (failed)
    s_goldenFailures.fetch_add(1, std::memory_order_relaxed);
}

void CountRelayCheck(bool failed) {
  s_relayChecks.fetch_add(1, std::memory_order_relaxed);
  if (failed) s_relayMismatches.fetch_add(1, std::memory_order_relaxed);
}

void CountHandoff(uint64_t bytes) {
  s_handoffs.fetch_add(1, std::memory_order_relaxed);
  s_handoffBytes.fetch_add(bytes, std::memory_order_relaxed);
}

void CountHandoffJob() { s_handoffJobs.fetch_add(1, std::memory_order_relaxed); }

void CountDecompPasses(const DecompressJobResult &r) {
  s_decompPasses.fetch_add(r.passes, std::memory_order_relaxed);
  if (r.failures) s_decompFailures.fetch_add(r.failures, std::memory_order_relaxed);
  if (r.goldenChecks) s_decompGolden.fetch_add(r.goldenChecks, std::memory_order_relaxed);
  if (r.buildNs) s_decompBuildNs.fetch_add(r.buildNs, std::memory_order_relaxed);
  if (r.decodeNs) {
    s_decompCopyNs.fetch_add(r.copyNs, std::memory_order_relaxed);
    s_decompDecodeNs.fetch_add(r.decodeNs, std::memory_order_relaxed);
    s_decompVerifyNs.fetch_add(r.verifyNs, std::memory_order_relaxed);
  }
}

void CountRamVerified(uint64_t bytes) {
  s_ramBytes.fetch_add(bytes, std::memory_order_relaxed);
}

void CountIoVerified(uint64_t bytes) {
  s_ioBytes.fetch_add(bytes, std::memory_order_relaxed);
}

std::wstring FormatErrorCpus(size_t maxEntries) {
  std::vector<std::pair<int, uint64_t>> entries;
  {
    std::lock_guard<std::mutex> lk(s_lpErrMtx);
    entries.assign(s_lpErrors.begin(), s_lpErrors.end());
  }
  std::sort(entries.begin(), entries.end(),
            [](const auto &a, const auto &b) { return a.second > b.second; });
  std::wstring out;
  for (size_t i = 0; i < entries.size() && i < maxEntries; ++i) {
    if (!out.empty()) out += L", ";
    out += (entries[i].first >= 0 ? DescribeLp(entries[i].first) : L"CPU ?") +
           L" x" + std::to_wstring(entries[i].second);
  }
  if (entries.size() > maxEntries)
    out += L", +" + std::to_wstring(entries.size() - maxEntries) + L" more";
  return out;
}
