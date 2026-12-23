// Scheduler.h - Work assignment, worker pool control and load patterns
#pragma once
#include "core/Common.h"

// Blocks the calling worker until it has a non-idle role or must terminate.
// Returns the role (Idle only when terminating) and the assignment generation
// it was read at (for AdmitWork).
WorkerRole WaitForRole(int workerIdx, const Worker &w, uint32_t *admittedGen);
// Starts one thread per g_Workers slot (idempotent).
void StartWorkerThreads();
// Terminates, wakes and joins all worker threads (and aux testers). A worker
// that does not return (its job loops forever on corrupted data) is reported
// and left behind instead of blocking the caller; see WorkersStuck.
void StopWorkerPool();
// Watchdog checks (250 ms each) without progress that count as a stalled
// worker, and the same time as the limit for leaving after a stop request.
int StallChecks();
// Watchdog checks within one job that count as a job without end.
int EndlessJobChecks();
// Storage tester of a starting mode. One that gave up in the previous mode (a
// switch during a run) is released: it tries again, and if that fails the new
// run says that storage is not tested. Also removes old files (CleanIoFolderOnce).
void PrepareIoStream(int mode);
// Last action of a worker thread.
void ReportWorkerStopped(Worker &w);
// True once a worker had to be left behind. Its memory must stay valid, so no
// new pool may start and the process has to end with ExitWithStuckWorkers.
bool WorkersStuck();
[[noreturn]] void ExitWithStuckWorkers(int exitCode);
void WaitForAssignmentChange(const Worker &worker, uint32_t generation);

// Frame load (Handoff.h): `comps` compute workers that never pause (game and
// render thread) and plan.members workers passing packets to each other, as far
// as slots exist. `place` turns the roles around the slots.
struct HandoffPlan;
void SetHandoffWork(int comps, const HandoffPlan &plan, int place);

// Interruptible pacing sleep for load patterns; returns false when the
// current mode loop must exit (stop/quit/mode change).
bool PatternSleep(int ms, int mode);

// True when `mode` can schedule RAM testers under the current `noRam` flag.
// Pure (unit tested).
bool ModeUsesRam(int mode, bool noRam);
// Dynamic phases in loop order (0-based; logs and displays count from 1).
enum DynamicPhase {
  kPhaseHeat,
  kPhaseAllUnits,
  kPhaseRam,
  kPhasePulseHeavy,
  kPhaseLoadSteps,
  kPhaseSim,
  kPhaseSmtMix,
  kPhasePulseLight,
  kPhaseFrames,
  kPhaseHotDrop,
  kPhaseBoost,
  kPhaseSweep,
  kPhaseRandom,
  kPhaseRamp,
  kPhaseDecomp,
  kPhaseSquare,
  kDynamicPhaseCount
};
constexpr int DYNAMIC_PHASES = kDynamicPhaseCount;
constexpr int DYNAMIC_PHASE_MS = 8000;
const wchar_t *DynamicPhaseName(int phase1Based);

// Workload classes of dynamic phases (applied only when the ISA is Auto).
enum PatternIsa { kIsaHeavy = 0, kIsaSim = 1, kIsaLight = 2, kIsaMix = 3 };
constexpr int kPatternIsaClasses = 4;
// WorkloadType for a phase class, or -1 when the user selected an ISA
// explicitly (the selection then applies to every phase).
int PatternWorkloadFor(int isaClass, int selectedWorkload);
// PatternIsa class of dynamic phase `phase0` (0-based) in loop `loop`;
// `random` picks the class in the random-mix phase. Pure (unit tested).
int DynamicPhaseIsaClass(int phase0, int loop, uint64_t random);
// Single-core sweep: every physical core in turn at maximum boost. The phase
// grows with the number of cores (3 s each, 8 to 48 s), so each core gets every
// load type in every loop; beyond 48 cores it continues in the next loop.
int SweepPhaseMs(int cores);
int SweepDwellMs(int cores); // per core, at least 1 s
int SweepVisits(int cores);  // cores visited per phase: all of them, at most 48
// Staircase ramp: busy workers of each step (equally long, at least 100 ms),
// rising to all `workers`. Several per step where the phase is too short for
// one at a time. Pure (unit tested).
std::vector<int> StaircasePlan(int workers);
// What one visit runs, in order; `percent` of the visit each (sum 100). Visits
// under 2 s hold compiler sim, decompression and one of the other classes,
// which changes with every complete sweep. Pure (unit tested).
struct SweepWindow {
  int isaClass = 0;
  bool decomp = false;
  int percent = 0;
};
std::vector<SweepWindow> SweepPlan(uint64_t sweep, int dwellMs);
// Draws cores in random order, each once before any core repeats. Independent
// random picks left single cores out for many loops.
class CoreDeck {
public:
  explicit CoreDeck(int cores) : order_((size_t)std::max(1, cores)) {
    for (size_t i = 0; i < order_.size(); ++i) order_[i] = (int)i;
  }
  int Next(std::mt19937_64 &rng) {
    if (at_ == order_.size()) at_ = 0;
    if (at_ == 0)
      for (size_t i = order_.size(); i > 1; --i) std::swap(order_[i - 1], order_[rng() % i]);
    return order_[at_++];
  }

private:
  std::vector<int> order_;
  size_t at_ = 0;
};
// Load class of window `window` of the frame phase. Pure (unit tested).
int FrameIsaClass(int window);
// Roles of window `window` in the light-load phases: alternates compute,
// decompression and (two threads) one of each, all at near-maximum boost.
// comps + decomp == threads. Pure (unit tested).
struct LightLoad {
  int comps = 0, decomp = 0;
};
LightLoad LightLoadFor(int window, int threads);
// PatternIsa class of compute jobs in that window: the next class in every
// window that computes, so one phase of eight runs all four. Pure (unit tested).
int LightLoadIsaClass(int window);
// Core Cycle with the ISA on Auto: what window `window` (counted per core over
// all its visits) runs. Every load type runs both steadily and as short bursts
// from idle; compiler sim first, because heavy SIMD lowers the boost clock and
// can hide undervolt faults. Pure (unit tested).
constexpr int CORE_CYCLE_WINDOWS = 10; // windows until the plan repeats
struct CoreCycleWindow {
  int isaClass = 0;   // PatternIsa of compute jobs
  bool decomp = false; // decompression instead of compute jobs
  bool bursts = false; // 20-150 ms on / off instead of constant load
};
CoreCycleWindow CoreCycleWindowFor(uint64_t window);
// Windows per visit of `dwellMs`: whole plans of windows up to 8 s each, but no
// window under 1 s (short visits continue the plan on the core's next visit).
int CoreCycleWindowsPerVisit(int dwellMs);
// Dynamic phase workload for the current selection, -1 = the selection applies.
int PatternWorkloadNow();
// Workload of compute jobs right now (dynamic override or the selection).
WorkloadType ActiveComputeWorkload();
// Worker slots before the first SMT sibling (one per core, fastest first).
int SmtPrimarySlots();
// Golden-value check interval for a mode and active compute worker count.
uint64_t GoldenInterval(int mode, int activeComputeWorkers, int type);

// Number of physical cores reachable by core cycling with the current pool.
int CoreCycleCoreCount();
