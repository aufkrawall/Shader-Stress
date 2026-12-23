// Patterns.cpp - Load patterns: the dynamic mode phase plan and core cycling.
//
// Dynamic mode aims at finding unstable hardware quickly: one loop of 2 to 3
// minutes covers every fault class once (heat, all units + IMC, synchronized fast
// load steps, idle->load steps, frame-paced tasks with data passed between cores,
// every core alone at max boost, SMT mixes),
// with randomized parameters per loop. Work running across load steps is
// paused in place or pulse-gated instead of aborted, so it is still verified.
#include "engine/Scheduler.h"
#include "engine/Handoff.h"
#include "engine/BenchProof.h"
#include "core/RunJournal.h"
#include "core/Topology.h"
#include "engine/Verification.h"
using namespace std::chrono_literals;

namespace {
struct PhaseDef {
  const wchar_t *name;
};
// Order: heavy phases first (heat soak), light-load boost phases while the
// silicon is hot, randomized and mixed phases last.
const PhaseDef kPhases[DYNAMIC_PHASES] = {
    {L"Heat soak: heavy ISA, all threads"},
    {L"All units: heavy ISA + decompress + RAM/IO"},
    {L"RAM load: one tester per fast core"},
    {L"Fast pulses: heavy ISA, 20 ms -> 250 us"},
    {L"Load steps from idle: heavy ISA"},
    {L"Compiler sim, all threads"},
    {L"SMT mix: compute + decompress per core"},
    {L"Fast pulses: light ISA, 20 ms -> 250 us"},
    {L"Game frames: busy threads + tasks passed between cores"},
    {L"Hot drop: all-core heat -> 1-2 boosting cores"},
    {L"Boost from idle: single-core bursts"},
    {L"Single-core sweep"},
    {L"Random mix: threads, roles, ISA, RAM/IO"},
    {L"Staircase ramp: heavy ISA"},
    {L"Decompress + RAM/IO"},
    {L"Square wave 50 ms: all units + RAM/IO"},
};

int SlotForReachableCore(int rank) {
  int seen = 0;
  const CpuTopology &t = GetTopology();
  for (size_t r = 0; r < t.corePrimary.size(); ++r) {
    int slot = WorkerSlotForCoreRank((int)r);
    if (slot < 0 || slot >= (int)g_Workers.size()) continue;
    if (seen++ == rank) return slot;
  }
  return 0;
}

std::wstring DescribeSlot(int slot) {
  const CpuTopology &t = GetTopology();
  return DescribeLp(slot >= 0 && slot < (int)t.workerOrder.size()
                        ? t.cpus[(size_t)t.workerOrder[(size_t)slot]].lp
                        : -1);
}

struct PhaseSnap {
  uint64_t jobs, aborted, pairs, mismatched, relayed, golden, decomp, ram, io, errors, parks, handoffs;
};

PhaseSnap Snap() {
  const VerifyStats v = GetVerifyStats();
  return {g_App.shaders.load(), v.computeAborted, v.pairsMatched, v.pairsMismatched, v.relayChecks,
          v.goldenChecks, v.decompPasses, v.ramBytesVerified, v.ioBytesVerified,
          g_App.errors.load(), PatternParkCount(), v.handoffs};
}

const wchar_t *IsaClassName(int cls) {
  switch (cls) {
  case kIsaHeavy: return L"heavy";
  case kIsaSim: return L"compiler sim";
  case kIsaMix: return L"mixed SIMD";
  default: return L"light";
  }
}

// On/off with true idle in the off window (C-state exits, full load steps)
// until `keepOn` returns false. Running jobs park in place and resume: nothing
// is discarded. Returns false when the mode loop must exit.
template <class KeepOn, class Rand>
bool RunBursts(int mode, int onLo, int onHi, int offLo, int offHi, Rand rand, KeepOn keepOn) {
  bool ok = true;
  while (ok && keepOn()) {
    ok = PatternSleep(rand(onLo, onHi), mode);
    if (!ok) break;
    PauseWork(true);
    ok = PatternSleep(rand(offLo, offHi), mode);
    PauseWork(false);
  }
  return ok;
}

// One line per phase / core visit so an error can be attributed to a load shape.
void LogLoadSummary(const std::wstring &what, const PhaseSnap &a, double sec, uint64_t startTick) {
  const PhaseSnap b = Snap();
  g_App.Log(what + Fmt(" summary (%.1f s): jobs +%llu, aborted +%llu, pairs +%llu "
                "(mismatched +%llu), cross-core repeats +%llu, handoffs +%llu, golden +%llu, decomp passes +%llu, parks +%llu, errors +%llu",
                sec, (unsigned long long)(b.jobs - a.jobs),
                (unsigned long long)(b.aborted - a.aborted), (unsigned long long)(b.pairs - a.pairs),
                (unsigned long long)(b.mismatched - a.mismatched),
                (unsigned long long)(b.relayed - a.relayed), (unsigned long long)(b.handoffs - a.handoffs),
                (unsigned long long)(b.golden - a.golden), (unsigned long long)(b.decomp - a.decomp),
                (unsigned long long)(b.parks - a.parks), (unsigned long long)(b.errors - a.errors)) +
            L", RAM +" + FmtBytes(b.ram - a.ram) + L", I/O +" + FmtBytes(b.io - a.io) +
            L", package power " +
            FormatPowerStats(GlobalPowerHistory().Between(startTick, GetTick())));
}
} // namespace

bool PatternSleep(int ms, int mode) {
  // Load-pattern pacing (defines the stress waveform); exits early when the
  // run stops or the mode changes.
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
  while (true) {
    if (!g_App.running || g_App.quit || g_App.mode != mode) return false;
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return true;
    auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
    std::this_thread::sleep_for(std::min<std::chrono::milliseconds>(left, 10ms));
  }
}

int CoreCycleCoreCount() {
  const CpuTopology &t = GetTopology();
  int n = 0;
  for (size_t r = 0; r < t.corePrimary.size(); ++r) {
    int slot = WorkerSlotForCoreRank((int)r);
    if (slot >= 0 && slot < (int)g_Workers.size()) ++n;
  }
  return n;
}

int SmtPrimarySlots() {
  const CpuTopology &t = GetTopology();
  const size_t n = std::min(g_Workers.size(), t.workerOrder.size());
  int primaries = 0;
  for (size_t i = 0; i < n && t.cpus[(size_t)t.workerOrder[i]].smt == 0; ++i) ++primaries;
  return primaries;
}

int PatternWorkloadFor(int isaClass, int selectedWorkload) {
  if (selectedWorkload != WL_AUTO) return -1; // explicit choice applies everywhere
  switch (isaClass) {
  case kIsaHeavy: return ResolveSelectedWorkload(WL_AUTO); // widest supported SIMD
  case kIsaSim: return WL_SCALAR_SIM;
  case kIsaMix: return NormalizeWorkloadSelection(WL_SIMD_MIX); // SSE2 / NEON without AVX2
  default: return WL_SCALAR;                                // SSE2 / NEON synthetic
  }
}

int PatternWorkloadNow() {
  const int cls = g_App.patternIsaClass.load(std::memory_order_relaxed);
  return cls < 0 ? -1 : PatternWorkloadFor(cls, g_App.selectedWorkload.load(std::memory_order_relaxed));
}

WorkloadType ActiveComputeWorkload() {
  const int p = PatternWorkloadNow();
  return p >= 0 ? (WorkloadType)p : ResolveSelectedWorkload(g_App.selectedWorkload.load());
}

int DynamicPhaseIsaClass(int phase0, int loop, uint64_t random) {
  // Heavy SIMD (most current, heat and droop) gets the largest share of the
  // all-core phases (~69%). Light-load / single-core phases rotate through all
  // classes: there a heavy ISA lowers boost clocks and raises voltage, which
  // hides undervolt / Curve Optimizer faults that the other classes expose at
  // maximum boost.
  static const int kSmtMix[3] = {kIsaHeavy, kIsaSim, kIsaMix}; // heavy on the first loop
  switch (phase0) {
  case kPhaseSim: return kIsaSim;   // all-core realistic compile load
  case kPhaseSmtMix: return kSmtMix[(unsigned)loop % 3];
  case kPhasePulseLight: return kIsaLight; // light-ISA pulses (higher V/F point)
  case kPhaseFrames: return FrameIsaClass(loop); // first window
  case kPhaseHotDrop: case kPhaseBoost: return LightLoadIsaClass(loop); // first window; changes within the phase
  case kPhaseSweep: return kIsaSim; // first window of every visit (SweepPlan)
  case kPhaseRandom: {              // random mix: 1/2 heavy, 1/4 sim, 1/8 light, 1/8 mixed
    const int r = (int)(random % 8);
    return r < 4 ? kIsaHeavy : (r < 6 ? kIsaSim : (r < 7 ? kIsaLight : kIsaMix));
  }
  default: return kIsaHeavy;        // heat, all units, pulses, steps, ramp, square wave
  }
}

int FrameIsaClass(int window) {
  static const int kRotate[3] = {kIsaMix, kIsaSim, kIsaLight};
  return kRotate[(unsigned)window % 3];
}

int SweepPhaseMs(int cores) { return std::clamp(cores, 1, 16) * 3000 < 8000 ? 8000 : std::min(cores, 16) * 3000; }

int SweepDwellMs(int cores) { return std::max(1000, SweepPhaseMs(cores) / std::max(1, cores)); }

int SweepVisits(int cores) { return std::clamp(SweepPhaseMs(cores) / SweepDwellMs(cores), 1, std::max(1, cores)); }

std::vector<int> StaircasePlan(int workers) {
  const int steps = std::clamp(workers, 1, DYNAMIC_PHASE_MS / 100);
  std::vector<int> plan;
  for (int k = 1; k <= steps; ++k) plan.push_back((int)(((int64_t)std::max(1, workers) * k + steps - 1) / steps));
  return plan;
}

std::vector<SweepWindow> SweepPlan(uint64_t sweep, int dwellMs) {
  static const int kOthers[3] = {kIsaLight, kIsaMix, kIsaHeavy};
  if (dwellMs < 2000) return {{kIsaSim, false, 40}, {kIsaSim, true, 30}, {kOthers[sweep % 3], false, 30}};
  return {{kIsaSim, false, 30}, {kIsaSim, true, 25}, {kIsaLight, false, 15}, {kIsaMix, false, 15}, {kIsaHeavy, false, 15}};
}

CoreCycleWindow CoreCycleWindowFor(uint64_t window) {
  static const CoreCycleWindow kPlan[CORE_CYCLE_WINDOWS] = {
      {kIsaSim, false, false},   {kIsaSim, false, true},  {kIsaSim, true, false},
      {kIsaLight, false, false}, {kIsaHeavy, false, false}, {kIsaLight, false, true},
      {kIsaSim, true, true},     {kIsaMix, false, false},  {kIsaHeavy, false, true},
      {kIsaMix, false, true}};
  return kPlan[window % CORE_CYCLE_WINDOWS];
}

int CoreCycleWindowsPerVisit(int dwellMs) {
  const int plans = std::max(1, (dwellMs + CORE_CYCLE_WINDOWS * 8000 - 1) / (CORE_CYCLE_WINDOWS * 8000));
  return std::clamp(dwellMs / 1000, 1, plans * CORE_CYCLE_WINDOWS);
}

int LightLoadIsaClass(int window) {
  static const int kRotate[kPatternIsaClasses] = {kIsaSim, kIsaMix, kIsaLight, kIsaHeavy};
  // Windows 0, 2, 3, 5, 6, ... compute (LightLoadFor): count those.
  const int w = std::max(0, window);
  return kRotate[(w / 3 * 2 + (w % 3 ? 1 : 0)) % kPatternIsaClasses];
}

LightLoad LightLoadFor(int window, int threads) {
  LightLoad l;
  switch (window % 3) {
  case 0: l.comps = threads; break;
  case 1: l.decomp = threads; break;
  default: // one thread: compute again (2/3 of the windows)
    l.decomp = threads / 2;
    l.comps = threads - l.decomp;
    break;
  }
  return l;
}

const wchar_t *DynamicPhaseName(int phase1Based) {
  if (phase1Based < 1 || phase1Based > DYNAMIC_PHASES) return L"-";
  return kPhases[phase1Based - 1].name;
}

void DynamicLoop() {
  DisablePowerThrottling();
  const int cpu = (int)g_Workers.size();
  const int mode = MODE_DYNAMIC;
  const int dur = DYNAMIC_PHASE_MS;
  const uint64_t seed = Mix64(GetTick() ^ 0x44594E414D4943ull);
  std::mt19937_64 rng(seed);
  const int cores = std::max(1, CoreCycleCoreCount());
  const int primaries = SmtPrimarySlots();
  int frameWindows = 0;   // moves the busy threads of the frame phase to other cores
  uint64_t sweepStep = 0; // core visits of the single-core sweep, across loops
  g_App.loops = 0;
  g_App.Log(Fmt("Dynamic: %d phases x %d s (single-core sweep %d s) per loop, pattern seed 0x%016llx, %d slots, %d cores, "
                "%d SMT-primary slots, ISA %s",
                DYNAMIC_PHASES, dur / 1000, SweepPhaseMs(cores) / 1000, (unsigned long long)seed, cpu, cores, primaries,
                g_App.selectedWorkload.load() == WL_AUTO ? "auto (per phase)" : "fixed by user"));
  auto Sleep = [&](int ms) { return PatternSleep(ms, mode); };
  auto Rand = [&](int lo, int hi) { return lo + (int)(rng() % (uint64_t)(hi - lo + 1)); };
  CoreDeck dropCores(cores), boostCores(cores); // every core before any repeats
  // RAM testers next to other work move on with every phase that uses them.
  int ramPhases = 0;
  auto NextRamPlan = [&] {
    return RamPlan{false, 1 + ramPhases++ % std::min(cpu, WorkAssignment::RAM_PLACES)};
  };
  const wchar_t *const kLightLoads = L"compiler sim, mixed SIMD, light, heavy ISA and decompression in turn";
  int isaClass = kIsaHeavy;
  auto SetIsa = [&](int cls) {
    isaClass = cls;
    g_App.patternIsaClass = cls; // resolved per job against the live selection
  };
  auto PhaseIsaName = [&]() {
    const int p = PatternWorkloadNow();
    return p >= 0 ? std::wstring(IsaClassName(isaClass)) + L" = " + GetResolvedISAName(p)
                  : GetResolvedISAName(g_App.selectedWorkload.load()) + L" (fixed by user)";
  };

  int only = std::clamp(g_RunOpts.dynamicPhase, 0, DYNAMIC_PHASES); // --phase
  if ((only == kPhaseRam + 1 && g_RunOpts.noRam) || (only == kPhaseFrames + 1 && cpu < 2)) {
    g_App.Log(L"Dynamic: the phase chosen with --phase cannot run with these options; running all phases");
    only = 0;
  }
  for (int pIdx = only ? only - 1 : 0; g_App.running && g_App.mode == mode;
       pIdx = only ? only - 1 : (pIdx + 1) % DYNAMIC_PHASES) {
    const int loop = g_App.loops.load();
    g_App.currentPhase = pIdx + 1;
    const auto phaseStart = std::chrono::steady_clock::now();
    const uint64_t phaseTick = GetTick(); // clock of the power readings
    auto elapsedMs = [&] {
      return (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                 std::chrono::steady_clock::now() - phaseStart)
          .count();
    };
    const PhaseSnap snap = Snap();
    bool ok = true;
    bool logged = false;
    // Named before the load starts: the last entry on disk after a freeze.
    auto Context = [&](int slot) {
      RunContextSet(Fmt("loop %d, phase %d/%d (", loop + 1, pIdx + 1, DYNAMIC_PHASES) +
                    DynamicPhaseName(pIdx + 1) + L")" + (slot >= 0 ? L", " + DescribeSlot(slot) : L""));
    };
    Context(-1);
    auto Start = [&](int cls, const wchar_t *load = nullptr) {
      SetIsa(cls);
      if (!logged)
        g_App.Log(L"Dynamic phase " + std::to_wstring(pIdx + 1) + L"/" +
                  std::to_wstring(DYNAMIC_PHASES) + L": " + DynamicPhaseName(pIdx + 1) +
                  L" [" + (load ? std::wstring(load) : PhaseIsaName()) + L"]");
      logged = true;
    };
    auto OnOff = [&](int onLo, int onHi, int offLo, int offHi, int untilMs) {
      ok = RunBursts(mode, onLo, onHi, offLo, offHi, Rand, [&] { return elapsedMs() < untilMs; });
    };

    switch (pIdx) {
    case kPhaseHeat: // heat soak: maximum current and temperature
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      SetWork(cpu, 0, false, false);
      ok = Sleep(dur);
      break;
    case kPhaseAllUnits: // every unit at once: SIMD + integer + memory controller + PCIe/DMA
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      SetWork(cpu - cpu / 4, cpu / 4, true, true, 0, NextRamPlan());
      ok = Sleep(dur);
      break;
    case kPhaseRam: // memory controller and modules at full bandwidth, silicon still hot
      if (g_RunOpts.noRam) continue; // nothing to run
      Start(kIsaHeavy, L"no compute");
      SetWork(0, 0, false, true, 0, {true, 0});
      ok = Sleep(dur);
      break;
    case kPhasePulseHeavy:   // synchronized package-wide load steps at rising frequency
    case kPhasePulseLight: { // ... and at the higher clocks of a light ISA
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      SetWork(cpu, 0, false, false);
      static const int kPeriodsUs[] = {20000, 5000, 1000, 250};
      for (int i = 0; ok && i < 4; ++i) {
        const int duty = Rand(30, 70);
        SetPulse(kPeriodsUs[i], duty);
        g_App.Log(Fmt("Dynamic pulses: period %d us, duty %d%%", kPeriodsUs[i], duty));
        ok = Sleep(dur / 4);
      }
      break;
    }
    case kPhaseLoadSteps: // idle -> full load steps (deep C-state exits, VRM step response)
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      SetWork(cpu, 0, false, false);
      OnOff(30, 300, 20, 300, dur);
      break;
    case kPhaseSim: // realistic shader-compile load on every thread (high all-core boost)
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      SetWork(cpu, 0, false, false);
      ok = Sleep(dur);
      break;
    case kPhaseSmtMix: { // per core: compiler sim on the primary, decompression on the sibling
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      const int c = (primaries > 0 && primaries < cpu) ? primaries : std::max(1, cpu / 2);
      SetWork(c, cpu - c, false, false);
      ok = Sleep(dur);
      break;
    }
    case kPhaseFrames: { // frame-paced tasks: partial load, short idles, data from other cores
      if (cpu < 2) continue; // nobody to hand a packet to
      Start(FrameIsaClass(loop), L"mixed SIMD, compiler sim and light ISA in turn");
      for (int window = loop; ok && elapsedMs() < dur; ++window) {
        static const int kFrameUs[] = {4000, 8333, 16667}; // 250, 120 and 60 frames/s
        const int busy = cpu >= 4 ? Rand(1, 2) : 0;        // game and render thread
        HandoffPlan plan;
        plan.members = cpu - busy;
        plan.packets = Rand(1, std::min(plan.members, HandoffRing::kMaxPackets));
        plan.hops = Rand(4, 16);
        plan.periodUs = kFrameUs[Rand(0, 2)];
        plan.seed = rng();
        g_App.Log(Fmt("Dynamic frames: %d busy + %d task threads, %d packets x %d handoffs per %.1f ms frame, ISA class ",
                      busy, plan.members, plan.packets, plan.hops, plan.periodUs / 1000.0) +
                  IsaClassName(FrameIsaClass(window)));
        SetIsa(FrameIsaClass(window));
        SetHandoffWork(busy, plan, frameWindows++);
        const int startMs = elapsedMs();
        ok = Sleep(std::min(2000, std::max(0, dur - startMs)));
        // Far fewer frames than planned: the load was heavier than intended, or
        // the system's timer too coarse for the idle parts.
        if (const auto ring = CurrentHandoffRing())
          g_App.Log(Fmt("Dynamic frames: %llu of %d planned frames in %d ms", (unsigned long long)ring->Frames(),
                        (int)((int64_t)(elapsedMs() - startMs) * 1000 / plan.periodUs), elapsedMs() - startMs));
      }
      break;
    }
    case kPhaseHotDrop:
      // The end of a shader-compile queue: all cores at full heat, then at once
      // only 1-2 of them, which jump to the highest boost bins while the
      // silicon is still hot and the voltage recovers from the load release.
      Start(kIsaHeavy, kLightLoads);
      for (int window = loop; ok && elapsedMs() < dur; ++window) {
        const int endMs = elapsedMs() + 1000;
        const int slot = SlotForReachableCore(dropCores.Next(rng));
        if (window != loop) Context(-1); // a fault in the all-core part is not this core's
        SetIsa(kIsaHeavy);
        SetWork(cpu, 0, false, false);
        ok = Sleep(Rand(200, 400));
        if (!ok) break;
        Context(slot);
        const LightLoad l = LightLoadFor(window, Rand(1, 2));
        SetIsa(LightLoadIsaClass(window));
        SetWork(l.comps, l.decomp, false, false, slot);
        ok = Sleep(std::max(0, endMs - elapsedMs()));
      }
      break;
    case kPhaseBoost: // a single core waking from idle into max boost, again and again
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()), kLightLoads);
      for (int window = loop; ok && elapsedMs() < dur; ++window) {
        SetIsa(LightLoadIsaClass(window));
        const LightLoad l = LightLoadFor(window, 1);
        const int slot = SlotForReachableCore(boostCores.Next(rng));
        Context(slot);
        SetWork(l.comps, l.decomp, false, false, slot);
        OnOff(20, 150, 20, 150, std::min(dur, elapsedMs() + 1000));
      }
      break;
    case kPhaseSweep: { // per-core boost: continues where the previous loop stopped
      Start(kIsaSim, kLightLoads);
      // Counted in visits, not by the clock: the window times are rounded down,
      // so one more visit could start just before the end of the phase.
      const int planned = SweepVisits(cores), dwell = SweepDwellMs(cores);
      const int firstRank = (int)(sweepStep % (uint64_t)cores);
      int visits = 0;
      while (ok && visits < planned) {
        const int slot = SlotForReachableCore((int)(sweepStep % (uint64_t)cores));
        Context(slot);
        for (const SweepWindow &win : SweepPlan(sweepStep / (uint64_t)cores, dwell)) {
          SetIsa(win.isaClass);
          SetWork(win.decomp ? 0 : 1, win.decomp ? 1 : 0, false, false, slot);
          ok = Sleep(dwell * win.percent / 100);
          if (!ok) break;
        }
        if (!ok) break;
        ++sweepStep;
        ++visits;
      }
      g_App.Log(Fmt("Dynamic sweep: cores %d-%d of %d (%d visits of %d ms); complete sweeps so far: %llu",
                    firstRank + 1, visits ? (int)((sweepStep - 1) % (uint64_t)cores) + 1 : firstRank + 1, cores,
                    visits, dwell, (unsigned long long)(sweepStep / (uint64_t)cores)));
      break;
    }
    case kPhaseRandom: // random combinations of roles, ISA, thread count and aux units
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      while (ok && elapsedMs() < dur) {
        SetIsa(DynamicPhaseIsaClass(pIdx, loop, rng()));
        const int c = Rand(0, cpu);
        const bool useRam = (rng() & 2) != 0;
        SetWork(c, Rand(0, cpu - c), (rng() & 1) != 0, useRam, 0, useRam ? NextRamPlan() : RamPlan{});
        ok = Sleep(Rand(300, 700));
      }
      break;
    case kPhaseRamp: { // staircase: 1, 2, ... all workers (load-line / VRM step response)
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      const std::vector<int> plan = StaircasePlan(cpu);
      for (size_t i = 0; ok && i < plan.size(); ++i) { // counted, so the last step is always all workers
        SetWork(plan[i], 0, false, false);
        ok = Sleep(dur / (int)plan.size());
      }
      break;
    }
    case kPhaseDecomp: // integer/branch decode plus memory controller and storage path
      Start(kIsaHeavy, L"no compute");
      SetWork(0, cpu, true, true, 0, NextRamPlan());
      ok = Sleep(dur);
      break;
    case kPhaseSquare: // whole-system 50 ms square wave including RAM/I/O traffic
      Start(DynamicPhaseIsaClass(pIdx, loop, rng()));
      SetWork(cpu - cpu / 4, cpu / 4, true, true, 0, NextRamPlan());
      OnOff(50, 50, 50, 50, dur);
      break;
    }
    PauseWork(false); // a stop during an off window must not leave jobs parked
    LogLoadSummary(L"Dynamic phase " + std::to_wstring(pIdx + 1), snap, elapsedMs() / 1000.0, phaseTick);
    if (ok && (only || pIdx == DYNAMIC_PHASES - 1))
      g_App.loops++;
  }
  SetPulse(0, 0);
  g_App.patternIsaClass = -1;
}

void CoreCycleLoop() {
  DisablePowerThrottling();
  const int mode = MODE_CORE_CYCLE;
  const int cores = std::max(1, CoreCycleCoreCount());
  const int dwellSec = std::max(1, g_RunOpts.coreCycleDwellSec);
  const int windows = CoreCycleWindowsPerVisit(dwellSec * 1000);
  const uint64_t seed = Mix64(GetTick() ^ 0x434F52454359ull);
  std::mt19937_64 rng(seed);
  auto Rand = [&](int lo, int hi) { return lo + (int)(rng() % (uint64_t)(hi - lo + 1)); };
  g_App.loops = 0;
  g_App.Log(L"Core cycle: " + std::to_wstring(cores) + L" cores, " +
            std::to_wstring(dwellSec) + L" s per core, " +
            (g_App.selectedWorkload.load() == WL_AUTO
                 ? L"ISA auto: " + std::to_wstring(windows) + L" windows per visit of compiler sim, " +
                       L"decompression, light, heavy and mixed SIMD, each constant and as bursts from idle " +
                       L"(burst seed " + FmtHex64(seed) + L")"
                 : L"ISA " + GetResolvedISAName(g_App.selectedWorkload.load()) + L" (fixed by user, constant)"));
  for (int rank = 0; g_App.running && g_App.mode == mode; rank = (rank + 1) % cores) {
    int slot = SlotForReachableCore(rank);
    g_App.cycleCore = rank;
    g_App.cycleNextTick = GetTick() + (uint64_t)dwellSec * 1000;
    g_App.currentPhase = rank + 1;
    g_App.Log(L"Core cycle: core " + std::to_wstring(rank + 1) + L"/" +
              std::to_wstring(cores) + L" -> " + DescribeSlot(slot));
    RunContextSet(Fmt("loop %d, core %d/%d, ", g_App.loops.load() + 1, rank + 1, cores) + DescribeSlot(slot));
    const PhaseSnap snap = Snap();
    const uint64_t visitTick = GetTick();
    const auto visitStart = std::chrono::steady_clock::now();
    auto elapsedMs = [&] {
      return (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                 std::chrono::steady_clock::now() - visitStart)
          .count();
    };
    bool ok = true;
    for (int i = 0; ok && i < windows; ++i) {
      // By core visit, not by a running count: every core gets the same plan.
      const CoreCycleWindow win = CoreCycleWindowFor((uint64_t)g_App.loops.load() * (uint64_t)windows + (uint64_t)i);
      const int untilMs = (int)((int64_t)dwellSec * 1000 * (i + 1) / windows);
      g_App.patternIsaClass = win.isaClass; // only applies while the selection is Auto
      const bool plan = g_App.selectedWorkload.load() == WL_AUTO;
      SetWork(plan && win.decomp ? 0 : 1, plan && win.decomp ? 1 : 0, false, false, slot);
      if (plan && win.bursts)
        ok = RunBursts(mode, 20, 150, 20, 150, Rand, [&] { return elapsedMs() < untilMs; });
      else
        ok = PatternSleep(std::max(0, untilMs - elapsedMs()), mode);
    }
    PauseWork(false); // a stop during an off window must not leave jobs parked
    LogLoadSummary(L"Core cycle core " + std::to_wstring(rank + 1), snap, elapsedMs() / 1000.0, visitTick);
    if (!ok) break;
    if (rank == cores - 1) {
      g_App.loops++;
      std::wstring errs = FormatErrorCpus(32);
      g_App.Log(L"Core cycle: loop " + std::to_wstring(g_App.loops.load()) +
                L" complete, CPU errors: " + (errs.empty() ? L"none" : errs));
    }
  }
  g_App.patternIsaClass = -1;
  g_App.cycleCore = -1;
}
