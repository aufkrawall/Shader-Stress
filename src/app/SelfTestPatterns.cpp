// SelfTestPatterns.cpp - --self-test units for dynamic load patterns: pause in
// place (jobs resume instead of being discarded), synchronized pulse gating,
// per-phase ISA choice and golden intervals. Helper threads are sequenced with
// futures only (no sleeps, no timing assumptions); never starts stress workers.
#include "engine/Scheduler.h"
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

// Regression (review of 8374c0d/6219e17): a pause published between the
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
            PatternWorkloadFor(kIsaLight, WL_AUTO) == WL_SCALAR,
        "patterns: Auto picks heavy SIMD / compiler sim / light ISA per phase");
  Check(PatternWorkloadFor(kIsaSim, WL_AVX2) == -1 && PatternWorkloadFor(kIsaHeavy, WL_SCALAR_SIM) == -1,
        "patterns: an explicit ISA selection applies to every phase");
  const int savedClass = g_App.patternIsaClass.load();
  const int savedSel = g_App.selectedWorkload.load();
  g_App.selectedWorkload = WL_AUTO;
  g_App.patternIsaClass = kIsaSim;
  const bool overridden = ActiveComputeWorkload() == WL_SCALAR_SIM;
  // Regression (review of 6219e17): the phase override was cached as a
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

  // Phase ISA plan: heavy SIMD has the largest share of compute phases; every
  // class reaches the light-load / single-core phases within 3 loops.
  int share[3] = {}, total = 0;
  bool lightPhasesRotate = true;
  for (int loop = 0; loop < 6; ++loop)
    for (int ph = 0; ph < DYNAMIC_PHASES; ++ph) {
      if (ph == 12) continue; // decompress + RAM/IO: no compute workers
      ++share[DynamicPhaseIsaClass(ph, loop, (uint64_t)(loop * 7 + ph))];
      ++total;
    }
  for (int ph : {7, 8, 9}) {
    bool seen[3] = {};
    for (int loop = 0; loop < 3; ++loop) seen[DynamicPhaseIsaClass(ph, loop, 0)] = true;
    lightPhasesRotate = lightPhasesRotate && seen[kIsaSim] && seen[kIsaHeavy] &&
                        (ph != 9 || seen[kIsaLight]);
  }
  Check(share[kIsaHeavy] * 100 >= total * 55 && share[kIsaHeavy] > share[kIsaSim] &&
            share[kIsaSim] > share[kIsaLight] && share[kIsaLight] > 0,
        "patterns: heavy ISA has the largest share, then compiler sim, then light",
        std::to_string(share[0]) + "/" + std::to_string(share[1]) + "/" + std::to_string(share[2]));
  Check(lightPhasesRotate && DynamicPhaseIsaClass(7, 0, 0) == kIsaSim &&
            DynamicPhaseIsaClass(0, 0, 0) == kIsaHeavy,
        "patterns: light-load phases rotate ISA per loop (compiler sim first)");

  // Regression: the sweep picked its ISA by loop while its core position moved
  // on by 8 cores per loop. Both repeat together at 12, 24 or 48 cores, so a
  // 24-core CPU ran one ISA class per core forever (12 cores: two of three).
  bool everyClass = true, oneSweepOneClass = true;
  std::string badCores;
  for (int cores = 1; cores <= 128; ++cores) {
    std::vector<int> seen((size_t)cores, 0);
    for (uint64_t step = 0; step < 3 * (uint64_t)cores; ++step) {
      seen[(size_t)(step % (uint64_t)cores)] |= 1 << SweepIsaClass(step, cores);
      oneSweepOneClass &= SweepIsaClass(step, cores) ==
                          SweepIsaClass(step - step % (uint64_t)cores, cores);
    }
    for (int s : seen)
      if (s != 7) {
        everyClass = false;
        badCores = std::to_string(cores) + " cores";
      }
  }
  Check(everyClass && oneSweepOneClass && SweepIsaClass(0, 8) == kIsaSim,
        "patterns: three full sweeps run every ISA class on every core (1-128 cores)", badCores);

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
} // namespace

void RunPatternSelfTests(SelfCheckFn check) {
  TestPauseAndPulse(check);
  TestPhasePlan(check);
}
