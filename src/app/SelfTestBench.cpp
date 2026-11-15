// SelfTestBench.cpp - --self-test units for the scored benchmark: the job
// stream's window range, the recorder's deadline and minute buckets, a
// simulated run that the watchdog cuts late, constant job sizes (modeled
// seed-to-seed score spread) and the workload revision fingerprint. Times are
// injected through a fake steady clock; no workload runs here.
#include "core/Common.h"
#include "engine/BenchProof.h"
#include "engine/Scheduler.h"
#include "engine/Verification.h"
#include <algorithm>
#include <queue>
#include <string>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
struct Checker {
  SelfCheckFn fn;
  void operator()(bool ok, const char *name, const std::string &detail = {}) const {
    fn(ok, name, detail);
  }
};

constexpr int64_t kSec = 1000000000;
constexpr int64_t kDeadline = 180 * kSec; // window [0, 180 s)
int64_t s_fakeNs = 0;
int64_t FakeClock() { return s_fakeNs; }

void TestStreamWindow(const Checker &check) {
  JobStream js(FakeClock);
  js.Reset(0x1234);
  js.BeginWindow(1, kDeadline);
  s_fakeNs = 0;
  const JobSpec j0 = js.Take(MODE_BENCHMARK);
  s_fakeNs = kDeadline - 1;
  const JobSpec j1 = js.Take(MODE_BENCHMARK); // 1 ns before the deadline: inside
  s_fakeNs = kDeadline;
  const JobSpec j2 = js.Take(MODE_BENCHMARK); // at the deadline: first job outside
  s_fakeNs = kDeadline + 5 * kSec;
  js.Take(MODE_BENCHMARK);
  check(j0.seq == 0 && j1.seq == 1 && j2.seq == 2 && j0.run == 0x1234 && j1.pairId == 0 &&
            j0.seed == j1.seed && j0.complexity == j1.complexity,
        "bench window: stream hands out (seq, run) pairs; both jobs of a pair compute one problem");
  check(js.CloseWindow(1) == 2 && js.CloseWindow(1) == 2 && js.Issued() == 4,
        "bench window: jobs started before the deadline end at the first take at/after it",
        std::to_string(js.CloseWindow(1)));
  check(js.CloseWindow(2) == kNoWindowJobs, "bench window: another window's cut is refused");
  // No take since the deadline: the cut fixes the range at the issued count.
  JobStream quiet(FakeClock);
  quiet.Reset(7);
  quiet.BeginWindow(3, kDeadline);
  s_fakeNs = 10 * kSec;
  quiet.Take(MODE_BENCHMARK);
  quiet.Take(MODE_BENCHMARK);
  s_fakeNs = kDeadline + kSec;
  const uint64_t quietJobs = quiet.CloseWindow(3);
  quiet.Take(MODE_BENCHMARK); // after the cut: outside
  check(quietJobs == 2 && quiet.CloseWindow(3) == 2,
        "bench window: a cut without a later take closes the range at the issued count");
  quiet.Reset(8);
  check(quiet.CloseWindow(3) == kNoWindowJobs && quiet.Issued() == 0 && quiet.RunSeed() == 8,
        "bench window: a stream reset drops the window");
}

void TestRecorderWindow(const Checker &check) {
  BenchRecorder rec(FakeClock);
  rec.Reset(0x55);
  rec.BeginWindow(4, 0, 180, 1000);
  s_fakeNs = 60 * kSec - 1;
  const bool m0 = rec.Record(0x55, WL_SCALAR_SIM, 0, 11);
  BenchWindowView v = rec.View();
  const bool noMinuteYet = v.minutesClosed == 0 && !v.closed && v.minuteJobs[0] == 1;
  s_fakeNs = 60 * kSec;
  const bool m1 = rec.Record(0x55, WL_SCALAR_SIM, 1, 12);
  v = rec.View();
  const bool minute0 = v.minutesClosed == 1 && v.minuteJobs[0] == 1 && v.minuteJobs[1] == 1;
  check(m0 && m1 && noMinuteYet && minute0,
        "bench window: jobs fall into the minute they finished in; minutes close on time");
  s_fakeNs = kDeadline - 1;
  const bool last = rec.Record(0x55, WL_SCALAR_SIM, 2, 13);
  s_fakeNs = kDeadline;
  const bool atDeadline = rec.Record(0x55, WL_SCALAR_SIM, 3, 14);
  s_fakeNs = kDeadline + 1;
  const bool after = rec.Record(0x55, WL_SCALAR_SIM, 4, 15);
  const bool straggler = rec.Record(0x99, WL_SCALAR_SIM, 5, 16);
  v = rec.View();
  check(last && !atDeadline && !after && !straggler && v.closed && v.minutesClosed == 3 &&
            v.minuteJobs[2] == 1 && v.counted == 3 && v.startTick == 1000 && v.seconds == 180,
        "bench window: a job finishing 1 ns before the deadline counts, at/after it does not",
        std::to_string(v.counted));
  BenchRecorder::Frozen f = rec.Cut(5, 3);
  check(!f.ok, "bench window: cutting another window's record is refused");
  f = rec.Cut(4, 3);
  check(f.ok && f.counted == 3 && f.results.size() == 3 && f.done[0] && f.done[1] && f.done[2] &&
            f.results[2] == 13 && !rec.Cut(4, 3).ok &&
            !rec.Record(0x55, WL_SCALAR_SIM, 6, 17),
        "bench window: the cut freezes the record once; later jobs are ignored");
  // A 90 s window: one full minute, the partial second minute never closes.
  rec.Reset(0x66);
  rec.BeginWindow(6, 0, 90, 0);
  s_fakeNs = 89 * kSec;
  rec.Record(0x66, WL_SCALAR_SIM, 0, 1);
  v = rec.View();
  check(v.minutesClosed == 1 && !v.closed && v.minuteJobs[1] == 1,
        "bench window: a shortened window reports only its full minutes");
  check(BenchMinuteRate(0) == 0 && BenchMinuteRate(29) == 0 && BenchMinuteRate(30) == 1 &&
            BenchMinuteRate(89) == 1 && BenchMinuteRate(90) == 2 && BenchMinuteRate(60 * 977) == 977,
        "bench window: minute rates are rounded, not truncated");
}

// Two simulated workers with fixed job lengths take and finish jobs in time
// order; the watchdog cuts `cutDelay` after the deadline. The result must not
// depend on the delay (the old cut counted whatever finished before a 250 ms
// poll of whole seconds).
struct SimCut {
  uint64_t jobs = 0, completed = 0, holes = 0;
  bool ok = false;
};
SimCut SimulateRun(int64_t cutDelay) {
  JobStream js(FakeClock);
  BenchRecorder rec(FakeClock);
  js.Reset(0xABCD);
  rec.Reset(0xABCD);
  js.BeginWindow(9, kDeadline);
  rec.BeginWindow(9, 0, 180, 0);
  const int64_t length[2] = {7 * kSec, 11 * kSec};
  int64_t finish[2];
  JobSpec job[2];
  for (int w = 0; w < 2; ++w) {
    s_fakeNs = 0;
    job[w] = js.Take(MODE_BENCHMARK);
    finish[w] = length[w];
  }
  const int64_t cutAt = kDeadline + cutDelay;
  for (;;) {
    const int w = finish[0] <= finish[1] ? 0 : 1;
    if (finish[w] > cutAt) break;
    s_fakeNs = finish[w];
    rec.Record(job[w].run, WL_SCALAR_SIM, job[w].seq, job[w].seed ^ 0x77);
    job[w] = js.Take(MODE_BENCHMARK);
    finish[w] += length[w];
  }
  s_fakeNs = cutAt;
  SimCut r;
  if (!rec.View().closed) return r;
  r.jobs = js.CloseWindow(9);
  const BenchRecorder::Frozen f = rec.Cut(9, r.jobs);
  r.ok = f.ok;
  for (uint64_t i = 0; i < r.jobs && f.ok; ++i) (f.done[i] ? r.completed : r.holes)++;
  r.ok = r.ok && r.completed == f.counted;
  return r;
}

void TestLateCut(const Checker &check) {
  const SimCut exact = SimulateRun(0);
  const SimCut late = SimulateRun(250000000);   // one watchdog poll late
  const SimCut stalled = SimulateRun(30 * kSec); // a stalled watchdog
  // Worker 0 finishes at 7..175 s (25 jobs), worker 1 at 11..176 s (16 jobs);
  // the jobs started at 175 s and 176 s are in flight at the deadline.
  check(exact.ok && exact.completed == 41 && exact.holes == 2 && exact.jobs == 43,
        "bench window: simulated run counts exactly the jobs finished inside 180 s",
        std::to_string(exact.completed) + " done, " + std::to_string(exact.holes) + " holes");
  check(late.ok && stalled.ok && late.jobs == exact.jobs && stalled.jobs == exact.jobs &&
            late.completed == exact.completed && stalled.completed == exact.completed &&
            stalled.holes == exact.holes && exact.holes <= 2,
        "bench window: a late watchdog cut gives the same score and commitment range",
        std::to_string(stalled.completed) + "/" + std::to_string(stalled.jobs));
}

// Arithmetic model of a 180 s run on 16 threads: job cost proportional to
// its complexity, workers take jobs from the stream in order. Returns the
// relative spread (max - min) / mean of the score over 12 run seeds.
double ModeledScoreSpread(int mode) {
  constexpr int kThreads = 16;
  constexpr double kUnitsPerSec = 14000.0 * 62.5; // ~1000 jobs/s on 16 threads
  double lo = 1e300, hi = 0, sum = 0;
  for (uint64_t run = 1; run <= 12; ++run) {
    const uint64_t runSeed = Mix64(run * 0x5EED);
    using Ev = std::pair<double, int>; // finish time, worker
    std::priority_queue<Ev, std::vector<Ev>, std::greater<Ev>> q;
    uint64_t seq = 0, done = 0;
    for (int w = 0; w < kThreads; ++w)
      q.push({ComplexityForPair(seq++ >> 1, runSeed, mode) / kUnitsPerSec, w});
    while (q.top().first < 180.0) {
      const Ev e = q.top();
      q.pop();
      ++done;
      q.push({e.first + ComplexityForPair(seq++ >> 1, runSeed, mode) / kUnitsPerSec, e.second});
    }
    const double score = (double)done / 180.0;
    lo = std::min(lo, score);
    hi = std::max(hi, score);
    sum += score;
  }
  return (hi - lo) / (sum / 12.0);
}

void TestConstantJobs(const Checker &check) {
  bool constant = true;
  for (uint64_t run : {(uint64_t)1, (uint64_t)0xABCD, GOLDEN_RATIO})
    for (uint64_t p = 0; p < 4096; ++p)
      constant &= ComplexityForPair(p, run, MODE_BENCHMARK) == BENCH_JOB_COMPLEXITY;
  check(constant && BENCH_JOB_COMPLEXITY == 14000,
        "bench jobs: every benchmark pair has the constant size (14,000 units)");
  // Regression: heavy-tailed benchmark jobs made the score depend on the
  // run seed's job mix. The dynamic distribution (the old benchmark one) must
  // show the effect, or the model proves nothing.
  const double bench = ModeledScoreSpread(MODE_BENCHMARK);
  const double dynamic = ModeledScoreSpread(MODE_DYNAMIC);
  check(bench < 0.002 && dynamic > 0.002,
        "bench jobs: modeled seed-to-seed score spread < 0.2% (heavy-tailed mix: above)",
        "constant " + std::to_string(bench * 100) + "%, heavy-tailed " +
            std::to_string(dynamic * 100) + "%");
}

// Everything that decides benchmark scores and job results, folded into one
// value: V5 goldens (corpus, (42, 1000), the scalar-sim golden job), job
// sizes of the stream, golden input and interval, window length.
uint64_t BenchWorkloadFingerprint(uint64_t v5Golden, uint64_t corpusGolden, uint64_t simGolden) {
  uint64_t h = Mix64(v5Golden) ^ Rotl64(Mix64(corpusGolden), 17) ^ Rotl64(Mix64(simGolden), 34);
  for (uint64_t v : {(uint64_t)BENCH_JOB_COMPLEXITY, SIM_GOLDEN_SEED, (uint64_t)SIM_GOLDEN_COMPLEXITY,
                     GoldenInterval(MODE_BENCHMARK, 16, WL_SCALAR_SIM),
                     (uint64_t)BENCHMARK_DURATION_SEC})
    h = Mix64(h ^ v);
  for (uint64_t p = 0; p < 64; ++p)
    h = Mix64(h ^ (uint64_t)ComplexityForPair(p, 0x5EED, MODE_BENCHMARK) ^ SeedForPair(p, 0x5EED));
  return h;
}

struct RevEntry {
  uint32_t rev;
  uint64_t fingerprint;
};
// APPEND-ONLY: one entry per kBenchWorkloadRev, never edit a past entry. A
// failing check means the benchmark workload changed: bump kBenchWorkloadRev
// (BenchProof.h), document it there and append the new fingerprint here.
constexpr RevEntry kRevHistory[] = {
    {1, 0xf20d6cca4eb766c9ull}, // 2026-11-15: constant jobs, exact window, sim golden job
};
} // namespace

// Called from the V5 self-test, which computes the goldens anyway.
void TestBenchWorkloadRevision(SelfCheckFn fn, uint64_t v5Golden, uint64_t corpusGolden,
                               uint64_t simGolden) {
  const Checker check{fn};
  const uint64_t fp = BenchWorkloadFingerprint(v5Golden, corpusGolden, simGolden);
  bool found = false, unique = true;
  for (size_t i = 0; i < std::size(kRevHistory); ++i) {
    if (kRevHistory[i].rev == kBenchWorkloadRev) found = kRevHistory[i].fingerprint == fp;
    for (size_t k = 0; k < i; ++k)
      unique &= kRevHistory[k].rev != kRevHistory[i].rev &&
                kRevHistory[k].fingerprint != kRevHistory[i].fingerprint;
  }
  char hex[32];
  std::snprintf(hex, sizeof(hex), "0x%016llx", (unsigned long long)fp);
  check(found && unique && kRevHistory[std::size(kRevHistory) - 1].rev == kBenchWorkloadRev,
        "bench workload revision: fingerprint pinned to kBenchWorkloadRev (bump it on any change)",
        "rev " + std::to_string(kBenchWorkloadRev) + " fingerprint " + hex);
}

void RunBenchSelfTests(SelfCheckFn fn) {
  const Checker check{fn};
  TestStreamWindow(check);
  TestRecorderWindow(check);
  TestLateCut(check);
  TestConstantJobs(check);
}
