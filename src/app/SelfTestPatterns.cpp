// SelfTestPatterns.cpp - --self-test units for dynamic load patterns: pause in
// place (jobs resume instead of being discarded), synchronized pulse gating,
// per-phase ISA choice and golden intervals. Helper threads are sequenced with
// futures only (no sleeps, no timing assumptions); never starts stress workers.
#include "core/Topology.h"
#include "engine/RelayCheck.h"
#include "engine/Scheduler.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <future>
#include <string>
#include <thread>
#include <vector>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
struct SavedPatternState {
  uint64_t assignment = g_App.assignment.load();
  uint32_t gen = g_App.workGen.load();
  uint64_t period = g_App.pulsePeriod.load(), on = g_App.pulseOn.load(),
           epoch = g_App.pulseEpoch.load();
  ~SavedPatternState() {
    g_App.assignment = assignment;
    g_App.workGen = gen;
    g_App.pulsePeriod = period;
    g_App.pulseOn = on;
    g_App.pulseEpoch = epoch;
  }
};

WorkAssignment ComputeOn(int worker) {
  WorkAssignment a;
  a.offset = worker;
  a.comps = 1;
  return a;
}

// The worker loop's admission (WaitForRole + AdmitWork) without waiting.
void AdmitCurrent(int worker) {
  const uint32_t gen = g_App.workGen.load(std::memory_order_acquire);
  AdmitWork(RoleOf(worker, WorkAssignment::Unpack(g_App.assignment.load())), gen);
}

// Regression (review of ce0339b/a24c5ad): a pause published between the
// worker's admission and BeginJob was ignored (BeginJob re-snapshotted the
// paused generation), so the job ran through the whole pause. BeginJob must
// park until resume. Sequenced by the park counter and a done flag (spin
// with yield on two events; no sleeps or timeouts).
bool PauseBeforeBeginParks() {
  g_App.assignment = ComputeOn(3).Pack();
  std::promise<void> admitted, go;
  std::future<void> goF = go.get_future();
  std::atomic<bool> done{false};
  bool ranWhilePaused = true;
  std::thread t([&] {
    JobContext &c = CurrentJob();
    c.worker = 3;
    c.preemptible = true;
    AdmitCurrent(3);
    admitted.set_value();
    goF.wait();
    BeginJob(WL_SCALAR, 1, 1);
    ranWhilePaused = WorkAssignment::Unpack(g_App.assignment.load()).paused;
    done = true;
  });
  admitted.get_future().wait();
  const uint64_t parks = PatternParkCount();
  PauseWork(true);
  go.set_value();
  while (!done.load() && PatternParkCount() == parks) std::this_thread::yield();
  const bool parked = PatternParkCount() != parks;
  PauseWork(false); // resume: a parked job continues
  t.join();
  return parked && !ranWhilePaused;
}

// Runs BeginJob on a helper thread (as compute worker `worker`), lets the
// caller change state between BeginJob and the stop check, and returns the
// result of StopRequested().
template <class Between>
bool StopCheckAcross(int worker, Between between) {
  std::promise<void> begun, go;
  std::future<void> goF = go.get_future();
  bool stopped = false;
  std::thread t([&] {
    JobContext &c = CurrentJob();
    c.worker = worker;
    c.preemptible = true;
    AdmitCurrent(worker);
    BeginJob(WL_SCALAR, 1, 1);
    begun.set_value();
    goF.wait();
    stopped = StopRequested();
  });
  begun.get_future().wait();
  between(go);
  t.join();
  return stopped;
}

void TestPauseAndPulse(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  SavedPatternState saved;
  g_App.pulsePeriod = 0;
  g_App.pulseOn = 0;

  WorkAssignment p = ComputeOn(3);
  p.paused = true;
  Check(WorkAssignment::Unpack(p.Pack()) == p && WorkAssignment::Unpack(p.Pack()).paused &&
            RoleOf(3, p) == WorkerRole::Compute,
        "patterns: paused flag round-trips and keeps roles");

  // Pause then resume: the job continues (parked in place, not discarded).
  g_App.assignment = ComputeOn(3).Pack();
  bool stopped = StopCheckAcross(3, [](std::promise<void> &go) {
    PauseWork(true);
    go.set_value();
    PauseWork(false);
  });
  Check(!stopped, "patterns: pause + resume keeps the running job");
  Check(!WorkAssignment::Unpack(g_App.assignment.load()).paused, "patterns: resume clears pause");

  // Pause, then the role changes while parked: the job stops (no deadlock).
  g_App.assignment = ComputeOn(3).Pack();
  stopped = StopCheckAcross(3, [](std::promise<void> &go) {
    PauseWork(true);
    go.set_value();
    WorkAssignment moved = ComputeOn(5); // worker 3 becomes idle
    moved.paused = true;
    g_App.assignment = moved.Pack();
    PauseWork(false); // publishes with a notify: wakes a parked job
  });
  Check(stopped, "patterns: role change while paused stops the job");

  Check(PauseBeforeBeginParks(), "patterns: pause between admission and BeginJob parks the job");
  Check(!WorkAssignment::Unpack(g_App.assignment.load()).paused, "patterns: resumed after park test");

  // Pulse gate: a job spinning in an off-window leaves it on a role change.
  g_App.assignment = ComputeOn(3).Pack();
  g_App.pulseEpoch = PulseNow();
  g_App.pulsePeriod = PulseTicksPerUs() * 1000000ull * 3600ull; // 1 h period
  g_App.pulseOn = 1;                                            // ~always off
  stopped = StopCheckAcross(3, [](std::promise<void> &go) {
    go.set_value();
    g_App.assignment = ComputeOn(5).Pack();
    g_App.workGen.fetch_add(1);
  });
  Check(stopped, "patterns: pulse off-window exits on role change");

  // Pulse gate: inside the on-window the job simply continues.
  g_App.assignment = ComputeOn(3).Pack();
  g_App.pulseEpoch = PulseNow();
  g_App.pulseOn = g_App.pulsePeriod.load(); // 100% on
  stopped = StopCheckAcross(3, [](std::promise<void> &go) { go.set_value(); });
  Check(!stopped, "patterns: pulse on-window continues");

  Check(PulseOnWindow(105, 100, 10, 6) && !PulseOnWindow(107, 100, 10, 6) &&
            PulseOnWindow(110, 100, 10, 6) && PulseOnWindow(5, 0, 0, 0),
        "patterns: pulse window arithmetic (period wrap, disabled)");
  const uint64_t c0 = PulseNow(), c1 = PulseNow();
  Check(c1 >= c0 && PulseTicksPerUs() >= 1, "patterns: pulse clock monotonic, calibrated",
        std::to_string(PulseTicksPerUs()) + " ticks/us");

  SetPulse(1000, 50);
  const uint64_t period = g_App.pulsePeriod.load();
  Check(period == 1000 * PulseTicksPerUs() && g_App.pulseOn.load() == period / 2,
        "patterns: SetPulse converts period and duty to clock ticks");
  SetPulse(0, 0);
  Check(g_App.pulsePeriod.load() == 0, "patterns: SetPulse(0) ends the pulse pattern");
}

void TestPhasePlan(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  bool named = true;
  for (int i = 1; i <= DYNAMIC_PHASES; ++i)
    named = named && std::wstring(DynamicPhaseName(i)) != L"-";
  Check(named && std::wstring(DynamicPhaseName(0)) == L"-" &&
            std::wstring(DynamicPhaseName(DYNAMIC_PHASES + 1)) == L"-",
        "patterns: every dynamic phase is named");
  Check(PatternWorkloadFor(kIsaHeavy, WL_AUTO) == ResolveSelectedWorkload(WL_AUTO) &&
            PatternWorkloadFor(kIsaSim, WL_AUTO) == WL_SCALAR_SIM &&
            PatternWorkloadFor(kIsaLight, WL_AUTO) == WL_SCALAR &&
            PatternWorkloadFor(kIsaMix, WL_AUTO) == NormalizeWorkloadSelection(WL_SIMD_MIX),
        "patterns: Auto picks heavy SIMD / compiler sim / light ISA per phase");
  Check(PatternWorkloadFor(kIsaSim, WL_AVX2) == -1 && PatternWorkloadFor(kIsaHeavy, WL_SCALAR_SIM) == -1,
        "patterns: an explicit ISA selection applies to every phase");
  const int savedClass = g_App.patternIsaClass.load();
  const int savedSel = g_App.selectedWorkload.load();
  g_App.selectedWorkload = WL_AUTO;
  g_App.patternIsaClass = kIsaSim;
  const bool overridden = ActiveComputeWorkload() == WL_SCALAR_SIM;
  // Regression (review of a24c5ad): the phase override was cached as a
  // workload at phase start, so a manual ISA choice only applied at the next
  // phase (~8 s later). The class now resolves against the live selection.
  g_App.selectedWorkload = WL_SCALAR;
  const bool manual = ActiveComputeWorkload() == ResolveSelectedWorkload(WL_SCALAR) &&
                      PatternWorkloadNow() == -1;
  g_App.selectedWorkload = WL_AUTO; // back to Auto mid-phase: the phase class applies again
  const bool backToAuto = ActiveComputeWorkload() == WL_SCALAR_SIM;
  g_App.patternIsaClass = -1;
  const bool selection = ActiveComputeWorkload() == ResolveSelectedWorkload(WL_AUTO);
  g_App.patternIsaClass = savedClass;
  g_App.selectedWorkload = savedSel;
  Check(overridden && selection, "patterns: compute jobs follow the phase ISA override");
  Check(manual && backToAuto,
        "patterns: a manual ISA change applies immediately inside a dynamic phase (and back to Auto)");
  Check(GoldenInterval(MODE_DYNAMIC, 1, WL_AVX2) == 8 && GoldenInterval(MODE_DYNAMIC, 2, WL_AVX2) == 8 &&
            GoldenInterval(MODE_DYNAMIC, 16, WL_AVX2) == 128 &&
            GoldenInterval(MODE_BENCHMARK, 1, WL_AVX2) == 64 &&
            GoldenInterval(MODE_CORE_CYCLE, 1, WL_SCALAR) == 8 &&
            GoldenInterval(MODE_STEADY, 1, WL_SCALAR) == 128,
        "patterns: frequent golden checks for 1-2 dynamic threads only");
  // The larger scalar-sim golden job (every class + spilling) runs less often:
  // benchmark overhead stays below 0.3% of the scored time.
  const double simOverhead = (double)SIM_GOLDEN_COMPLEXITY /
                             ((double)GoldenInterval(MODE_BENCHMARK, 16, WL_SCALAR_SIM) *
                              (double)BENCH_JOB_COMPLEXITY);
  Check(GoldenInterval(MODE_BENCHMARK, 16, WL_SCALAR_SIM) == 512 &&
            GoldenInterval(MODE_DYNAMIC, 1, WL_SCALAR_SIM) == 32 &&
            GoldenInterval(MODE_DYNAMIC, 16, WL_SCALAR_SIM) == 512 && simOverhead < 0.003,
        "patterns: scalar-sim golden interval keeps benchmark overhead < 0.3%",
        std::to_string(simOverhead * 100) + "%");
  Check(SmtPrimarySlots() >= 0, "patterns: SMT primary slot count");

  // Phase ISA plan: heavy SIMD has the largest share of the all-core phases.
  int share[kPatternIsaClasses] = {}, total = 0;
  for (int loop = 0; loop < 6; ++loop)
    for (int ph : {kPhaseHeat, kPhaseAllUnits, kPhasePulseHeavy, kPhaseLoadSteps, kPhaseSim, kPhaseSmtMix,
                   kPhasePulseLight, kPhaseRandom, kPhaseRamp, kPhaseSquare})
      for (uint64_t random = 0; random < 8; ++random) {
        ++share[DynamicPhaseIsaClass(ph, loop, random)];
        ++total;
      }
  Check(share[kIsaHeavy] * 100 >= total * 60 && share[kIsaHeavy] > 2 * share[kIsaSim] &&
            share[kIsaSim] > share[kIsaLight] && share[kIsaLight] > share[kIsaMix] && share[kIsaMix] > 0,
        "patterns: heavy ISA has the largest share of the all-core phases, then compiler sim, light, mixed",
        std::to_string(share[0]) + "/" + std::to_string(share[1]) + "/" + std::to_string(share[2]) + "/" +
            std::to_string(share[3]));

  // Regression: hot drop and single-core bursts never ran the light ISA. Their
  // eight 1 s windows start at the loop number and must cover every class.
  bool lightPhasesRotate = true, framesRotate = true;
  for (int loop = 0; loop < 24; ++loop) {
    int seen = 0, frames = 0;
    for (int window = loop; window < loop + DYNAMIC_PHASE_MS / 1000; ++window)
      if (LightLoadFor(window, 1).comps) seen |= 1 << LightLoadIsaClass(window);
    for (int window = loop; window < loop + DYNAMIC_PHASE_MS / 2000; ++window) frames |= 1 << FrameIsaClass(window);
    lightPhasesRotate &= seen == 0xF;
    framesRotate &= frames == (1 << kIsaSim | 1 << kIsaLight | 1 << kIsaMix);
  }
  Check(lightPhasesRotate && DynamicPhaseIsaClass(kPhaseHotDrop, 0, 0) == kIsaSim,
        "patterns: light-load phases run every ISA class within one phase (compiler sim first)");
  Check(framesRotate, "patterns: every frame phase runs mixed SIMD, compiler sim and light ISA");

  // Single-core sweep. Regressions: the ISA once aliased with the core position
  // (one class per core forever on 12, 24 or 48 cores); one second per core and
  // loop, split over three loops, left a core a few checked jobs per load type.
  bool everyClass = true, timing = true;
  std::string badCores;
  for (int cores = 1; cores <= 128; ++cores) {
    const int dwell = SweepDwellMs(cores), phase = SweepPhaseMs(cores);
    timing &= phase >= 8000 && phase <= 48000 && dwell >= 1000 && (cores > 16 || dwell >= 3000) &&
              (cores > 48 || dwell * cores <= phase);
    // Regression: with 17, 18, 22, ... cores the rounded-down windows left time
    // for one visit too many at the end of the phase.
    timing &= SweepVisits(cores) == std::min(cores, 48) && SweepVisits(cores) * dwell <= phase;
    int seen = 0, sweeps = 0; // bit 4: decompression
    for (; sweeps < 3 && seen != 0x1F; ++sweeps) {
      int percent = 0;
      for (const SweepWindow &w : SweepPlan((uint64_t)sweeps, dwell)) {
        seen |= 1 << (w.decomp ? kPatternIsaClasses : w.isaClass);
        percent += w.percent;
        timing &= dwell * w.percent / 100 >= 300;
      }
      timing &= percent == 100;
    }
    if (seen != 0x1F || (cores <= 24 && sweeps != 1)) {
      everyClass = false;
      badCores = std::to_string(cores) + " cores: " + std::to_string(sweeps) + " sweeps";
    }
  }
  Check(everyClass && !SweepPlan(0, 1000)[0].decomp && SweepPlan(0, 1000)[0].isaClass == kIsaSim,
        "patterns: every core gets every load type per sweep (up to 24 cores) or within three", badCores);
  Check(timing, "patterns: sweep time per core, phase length and window split");

  // Cores of the hot-drop and burst windows: each one before any repeats.
  bool fair = true;
  std::mt19937_64 rng(7);
  for (int cores : {1, 2, 6, 8, 24}) {
    CoreDeck deck(cores);
    for (int round = 0; round < 5; ++round) {
      std::vector<int> count((size_t)cores, 0);
      for (int i = 0; i < cores; ++i) ++count[(size_t)deck.Next(rng)];
      for (int c : count) fair &= c == 1;
    }
  }
  Check(fair, "patterns: hot-drop and burst windows reach every core before one repeats");

  // Core Cycle on Auto: it used to run only the widest SIMD ISA at constant
  // load. One plan covers every load type, each constant and in bursts, for
  // every visit length within a few visits.
  bool everyLoad = true, simFirst = !CoreCycleWindowFor(0).decomp && CoreCycleWindowFor(0).isaClass == kIsaSim;
  std::string badDwell;
  for (int dwellMs : {1000, 2000, 5000, 8000, 10000, 60000, 80000, 81000, 600000}) {
    const int windows = CoreCycleWindowsPerVisit(dwellMs);
    int seen = 0; // bit per (load type, bursts); decompression is the last type
    for (int visit = 0; visit < CORE_CYCLE_WINDOWS; ++visit)
      for (int i = 0; i < windows; ++i) {
        const CoreCycleWindow w = CoreCycleWindowFor((uint64_t)visit * (uint64_t)windows + (uint64_t)i);
        seen |= 1 << ((w.decomp ? kPatternIsaClasses : w.isaClass) * 2 + w.bursts);
      }
    const int windowMs = dwellMs / windows;
    if (seen != 0x3FF || windowMs < 1000 || windowMs > 8000 ||
        (dwellMs >= 10000 && windows % CORE_CYCLE_WINDOWS != 0)) {
      everyLoad = false;
      badDwell = std::to_string(dwellMs) + " ms: " + std::to_string(windows) + " windows";
    }
  }
  Check(everyLoad && simFirst,
        "patterns: core cycle on Auto runs every load type, constant and in bursts, on every core", badDwell);

  // Light-load phases also decode at 1-2 threads (near-maximum boost).
  bool plan = true;
  int compsOf[3] = {}, decompOf[3] = {};
  for (int window = 0; window < 12; ++window)
    for (int threads : {1, 2}) {
      const LightLoad l = LightLoadFor(window, threads);
      plan &= l.comps >= 0 && l.decomp >= 0 && l.comps + l.decomp == threads;
      compsOf[threads] += l.comps > 0;
      decompOf[threads] += l.decomp > 0;
      const WorkAssignment a = PlanWork(16, 0, l.comps, l.decomp, false, false, 5, false);
      plan &= a.Active() == threads && a.offset == 5 && a.comps == l.comps && a.decomp == l.decomp;
    }
  Check(plan && compsOf[1] == 8 && decompOf[1] == 4 && compsOf[2] == 8 && decompOf[2] == 8,
        "patterns: light-load windows alternate compute, decompression and one of each",
        std::to_string(compsOf[1]) + "/" + std::to_string(decompOf[1]) + " " +
            std::to_string(compsOf[2]) + "/" + std::to_string(decompOf[2]));
}

// Cross-core checks of single-core phases (RelayCheck.h). "Cores" are plain
// functions here: wrong ones flip a bit in every result they compute.
void TestRelayChecks(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  constexpr uint32_t kType = WL_SCALAR_SIM;
  auto truth = [](uint64_t seed) { return Mix64(seed); };
  // One core's turn: repeats what it is offered, then leaves 4 own jobs.
  // `bad` = this core is wrong in the same way every time.
  struct Turn {
    int agree = 0, self = 0, disputed = 0, first = 0, other = 0;
    int suspectLp = -1; // core blamed by a decided dispute
  };
  uint64_t nextSeed = 1;
  auto run = [&](RelayTable &t, int core, bool bad) {
    Turn r;
    auto compute = [&](uint64_t seed) { return truth(seed) ^ (bad ? 0x10ull : 0ull); };
    RelayEntry e;
    while (t.Take(kType, core, e)) {
      const uint64_t mine = compute(e.seed);
      const uint64_t again = RelayTable::NeedsRerun(e, core, mine) ? compute(e.seed) : mine;
      switch (t.Settle(e, core, core * 10, mine, again)) {
      case RelayVerdict::Agree: ++r.agree; break;
      case RelayVerdict::SuspectSelf: ++r.self; break;
      case RelayVerdict::Disputed: ++r.disputed; break;
      case RelayVerdict::SuspectFirst: ++r.first; r.suspectLp = e.lp; break;
      case RelayVerdict::SuspectOther: ++r.other; r.suspectLp = e.otherLp; break;
      case RelayVerdict::Confirmed: break; // pair disputes only (TestPairDisputes)
      }
    }
    for (int i = 0; i < 4; ++i, ++nextSeed)
      t.Store(kType, nextSeed, 12000, compute(nextSeed), core, core * 10, core, core * 10);
    return r;
  };

  // Regression: in single-core phases both halves of a pair ran on the same
  // core, so this fault matched itself in every pair.
  PairTable pairs;
  JobSpec spec;
  spec.pairId = 1;
  pairs.Submit(kType, spec, truth(1) ^ 0x10, 0, 10, nullptr);
  const bool blind = pairs.Submit(kType, spec, truth(1) ^ 0x10, 0, 10, nullptr) == PairOutcome::Match;
  RelayTable t;
  run(t, 0, false);
  const Turn wrongSecond = run(t, 1, true);
  const Turn third = run(t, 2, false);
  Check(blind && wrongSecond.disputed == 4 && wrongSecond.agree == 0 && third.other == 4 &&
            third.suspectLp == 10 && third.first == 0,
        "relay: a core that is always wrong is found by the next core, the third core names it",
        std::to_string(wrongSecond.disputed) + " disputed, " + std::to_string(third.other) + " decided");

  t.Reset();
  run(t, 0, true); // the faulty core comes first
  const Turn healthy = run(t, 1, false);
  const Turn judge = run(t, 2, false);
  Check(healthy.disputed == 4 && judge.first == 4 && judge.suspectLp == 0 && judge.other == 0,
        "relay: the faulty core is named also when it ran first", std::to_string(judge.first) + " decided");

  t.Reset();
  run(t, 0, false);
  const Turn confirm = run(t, 1, false);
  const Turn outvoted = run(t, 2, true);
  Check(confirm.agree == 4 && outvoted.self == 4 && outvoted.disputed == 4,
        "relay: two agreeing cores outvote a third at once (one-core results stay undecided)",
        std::to_string(outvoted.self) + " self, " + std::to_string(outvoted.disputed) + " disputed");

  // A one-time error: the second run on the same core is right again.
  t.Reset();
  t.Store(kType, 5, 12000, truth(5), 0, 0, 0, 0);
  RelayEntry e;
  const bool offered = t.Take(kType, 1, e) && RelayTable::NeedsRerun(e, 1, 1);
  const bool self = offered && t.Settle(e, 1, 10, 1, truth(5)) == RelayVerdict::SuspectSelf;
  RelayEntry again;
  Check(self && !t.Take(kType, 1, again) && t.Take(kType, 2, again) && !again.disputed,
        "relay: a one-time error blames the repeating core, the job goes to another core");

  t.Reset();
  t.Store(kType, 1, 12000, 1, 0, 0, 0, 0);
  t.Store(kType, 2, RelayTable::kMaxComplexity + 1, 1, 0, 0, 0, 0); // spike job
  t.Store(kType, 3, 12000, 1, -1, -1, -1, -1);                      // placement unknown
  t.Store(kType, 4, 12000, 1, 0, 0, 1, 10);                         // the pair spanned two cores
  Check(t.Size() == 2 && !t.Take(kType, 0, e) && !t.Take(WL_AVX2, 1, e) && !t.Take(kType, -1, e) &&
            t.Take(kType, 1, e) && e.seed == 1 && !t.Take(kType, 1, e) && t.Take(kType, 2, e) && e.seed == 4,
        "relay: only jobs of the same workload from other cores are repeated");
  t.Store(WL_AVX2, 7, 1, 1, 0, 0, 0, 0); // another load type of the same visit
  for (uint64_t s = 0; s <= RelayTable::kCapacity; ++s) t.Store(kType, 100 + s, 1, 1, 0, 0, 0, 0);
  bool oldestGone = t.Size() == RelayTable::kCapacity + 1;
  while (t.Take(kType, 1, e)) oldestGone &= e.seed != 100;
  Check(oldestGone && t.Size() == 1 && t.Take(WL_AVX2, 1, e) && e.seed == 7,
        "relay: bounded per workload, the oldest job of that workload is dropped");

  // Regression: a core with > kCapacity jobs in one visit evicted unsettled
  // disputes before a third core could decide them.
  t.Reset();
  t.Store(kType, 777, 12000, truth(777), 0, 0, 0, 0);
  const bool disputed = t.Take(kType, 1, e) &&
                        t.Settle(e, 1, 10, truth(777) ^ 0x10, truth(777) ^ 0x10) == RelayVerdict::Disputed;
  for (uint64_t s = 0; s < RelayTable::kCapacity + 64; ++s) t.Store(kType, 2000 + s, 12000, 1, 1, 10, 1, 10);
  const bool kept = t.Take(kType, 2, e) && e.disputed && e.seed == 777 &&
                    t.Settle(e, 2, 20, truth(777), truth(777)) == RelayVerdict::SuspectOther;
  Check(disputed && kept && t.Size() == RelayTable::kCapacity - 1,
        "relay: unsettled disputes survive later stores until a third core decides them");

  const uint64_t cpuErrors = GetVerifyStats().cpuErrors;
  AddHardwareErrors(ErrorSource::Cpu, -1, 1);
  const bool unknown = FormatErrorCpus(64).find(L"CPU ?") != std::wstring::npos;
  AttributeCpuError(GetTopology().cpus[0].lp);
  Check(unknown && FormatErrorCpus(64).find(L"CPU ?") == std::wstring::npos &&
            GetVerifyStats().cpuErrors == cpuErrors + 1,
        "relay: a decided dispute moves its error to the faulty CPU without counting it twice");
  const std::wstring before = FormatErrorCpus(64);
  AttributeCpuError(GetTopology().cpus[0].lp);
  Check(FormatErrorCpus(64) == before, "relay: a dispute settled after its run ended blames nobody");
}

// Regression: when a job pair differed, the second core repeated the job and
// blamed the other one if it got its own result again. A core that is wrong in
// the same way every time therefore accused a healthy one.
void TestPairDisputes(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  constexpr uint32_t kType = WL_AVX2;
  constexpr uint64_t kRight = 0x55, kWrong = 0x57;
  // Core 1 (lp 10) finished first, core 2 (lp 20) found the difference.
  auto blamed = [&](uint64_t first, uint64_t second, int judge, uint64_t judged, RelayVerdict *verdict) {
    RelayTable t;
    t.Dispute(kType, 9, 400000, 1, 10, first, 2, 20, second);
    RelayEntry e;
    if (t.OpenDisputes() != 1 || t.TakeDispute(2, e) || !t.TakeDispute(judge, e) || t.OpenDisputes()) return -2;
    *verdict = t.Settle(e, judge, judge * 10, judged, judged);
    return *verdict == RelayVerdict::SuspectFirst ? e.lp : *verdict == RelayVerdict::SuspectOther ? e.otherLp : -1;
  };
  RelayVerdict v;
  Check(blamed(kRight, kWrong, 3, kRight, &v) == 20 && blamed(kWrong, kRight, 3, kRight, &v) == 10,
        "pair disputes: a third core names the wrong one, whichever found the difference");
  Check(blamed(kWrong, kRight, 1, kRight, &v) == 10 && blamed(kWrong, kRight, 1, 0x77, &v) == 10,
        "pair disputes: a core that cannot repeat its own result is the faulty one (no third core needed)");

  RelayTable t;
  RelayEntry e;
  t.Dispute(kType, 9, 400000, 1, 10, kWrong, 2, 20, kRight);
  bool open = t.TakeDispute(1, e) && !RelayTable::NeedsRerun(e, 1, 0x77) &&
              t.Settle(e, 1, 10, kWrong, kWrong) == RelayVerdict::Confirmed;
  open &= t.OpenDisputes() == 1 && !t.TakeDispute(1, e) && !t.TakeDispute(2, e);
  open &= t.TakeDispute(3, e) && RelayTable::NeedsRerun(e, 3, 0x99) &&
          t.Settle(e, 3, 30, 0x99, 0x99) == RelayVerdict::SuspectSelf;
  open &= !t.TakeDispute(3, e) && t.TakeDispute(4, e) && t.Settle(e, 4, 40, kRight, kRight) == RelayVerdict::SuspectFirst;
  Check(open && !t.OpenDisputes() && !t.Size(),
        "pair disputes: stay open while both cores repeat their result or the third is unstable itself");
  Check(!t.Dispute(kType, 1, 1, 1, 10, 1, 1, 11, 2) && !t.Dispute(kType, 1, 1, -1, -1, 1, 2, 20, 2) && !t.Size(),
        "pair disputes: SMT siblings and unknown cores have no other core to ask");
  t.Dispute(kType, 9, 1, 1, 10, kWrong, 2, 20, kRight);
  t.Reset();
  Check(!t.OpenDisputes(), "pair disputes: a new run starts without them");

  // Regression: --stop-on-error ended the run before the faulty CPU was named.
  // A dispute counts as unsettled from the error on, also while it is repeated.
  bool counted = !t.UnsettledDisputes();
  {
    const RelayTable::Hold hold(t);
    counted &= t.UnsettledDisputes() == 1; // error counted, dispute not open yet
    t.Dispute(kType, 9, 1, 1, 10, kWrong, 2, 20, kRight);
  }
  counted &= t.UnsettledDisputes() == 1 && t.TakeDispute(3, e) && !t.OpenDisputes() && t.UnsettledDisputes() == 1;
  t.PutBack(e); // interrupted
  counted &= t.UnsettledDisputes() == 1 && t.TakeDispute(1, e) &&
             t.Settle(e, 1, 10, kWrong, kWrong) == RelayVerdict::Confirmed && t.UnsettledDisputes() == 1 &&
             t.TakeDispute(3, e) && t.Settle(e, 3, 30, kRight, kRight) == RelayVerdict::SuspectFirst &&
             !t.UnsettledDisputes();
  t.Store(kType, 11, 100, kRight, 1, 10, 1, 10); // agreed on one core, then another differs
  counted &= !t.UnsettledDisputes() && t.Take(kType, 2, e) &&
             t.Settle(e, 2, 20, kWrong, kWrong) == RelayVerdict::Disputed && t.UnsettledDisputes() == 1 &&
             t.TakeDispute(3, e);
  t.Reset(); // the next run begins while core 3 repeats the job
  counted &= t.Settle(e, 3, 30, kRight, kRight) == RelayVerdict::Agree && !t.UnsettledDisputes();
  t.PutBack(e);
  counted &= !t.Size() && !t.UnsettledDisputes();
  for (uint64_t s = 0; s < RelayTable::kCapacity + 5; ++s) t.Dispute(kType, s, 1, 1, 10, kWrong, 2, 20, kRight);
  counted &= t.UnsettledDisputes() == (int)RelayTable::kCapacity && t.OpenDisputes() == t.UnsettledDisputes();
  Check(counted, "pair disputes: unsettled from the error until the verdict, never across runs",
        std::to_string(t.UnsettledDisputes()) + " unsettled");

  ErrorStop stop(3);
  bool waits = !stop.Due(0, 0) && !stop.Due(0, 1);                         // no error
  for (int i = 0; i < 3; ++i) waits &= !stop.Due(1, 1);                    // the verdict is on its way
  Check(waits && stop.Due(1, 1) && ErrorStop(3).Due(1, 0) && ErrorStop(3).Due(5, 0),
        "stop on error: waits for the faulty CPU's name, but not for ever");
}

void TestStaircase(SelfCheckFn check) {
  bool ok = true;
  std::string bad;
  for (int workers = 1; workers <= 600; ++workers) {
    const std::vector<int> plan = StaircasePlan(workers);
    bool good = !plan.empty() && plan.front() >= 1 && plan.back() == workers &&
                DYNAMIC_PHASE_MS / (int)plan.size() >= 100 && (workers > 80 || plan.size() == (size_t)workers);
    for (size_t i = 1; i < plan.size(); ++i) good &= plan[i] > plan[i - 1];
    if (!good && ok) bad = std::to_string(workers) + " workers";
    ok &= good;
  }
  check(ok, "patterns: the staircase rises to all workers on every CPU (it stopped at 80)", bad);
}
} // namespace

void RunPatternSelfTests(SelfCheckFn check) {
  TestPauseAndPulse(check);
  TestPhasePlan(check);
  TestRelayChecks(check);
  TestPairDisputes(check);
  TestStaircase(check);
}
