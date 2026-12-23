// Workloads.h - Synthetic kernel API, job context and stop/preemption checks
#pragma once
#include "core/Common.h"

// ---------------------------------------------------------------------------
// Synthetic power kernels
// ---------------------------------------------------------------------------
// Each kernel streams a per-thread work buffer of complex numbers through
// radix-4 butterfly networks (FMA-dense, store-every-result) whose matrices
// are unitary: values stay bounded with full-entropy mantissas (maximum
// switching activity) and any computation error persists until the final
// checksum (nothing saturates to inf/0 and masks it). An independent integer
// multiply/rotate/divide network runs alongside on the GPR side.
//
// Tuning knobs (override with -D, see sweep_power.ps1):
#ifndef SYNTH_BUF_KIB
#define SYNTH_BUF_KIB 512        // per-thread work buffer (L2/L3 traffic)
#endif
#ifndef SYNTH_ROUNDS
#define SYNTH_ROUNDS 1           // in-register butterfly rounds per load/store
#endif

constexpr size_t SYNTH_BUF_DOUBLES = (size_t)SYNTH_BUF_KIB * 1024 / sizeof(double);
static_assert(SYNTH_BUF_KIB >= 32, "SYNTH_BUF_KIB must be at least 32");
static_assert(SYNTH_BUF_DOUBLES % 4096 == 0, "SYNTH_BUF_KIB must be a multiple of 32");
static_assert(SYNTH_ROUNDS >= 1 && SYNTH_ROUNDS <= 16, "SYNTH_ROUNDS out of range");

// Map to the opposite buffer half for every supported (even) vector count.
// XOR only wraps correctly for powers of two; keep that fast path unchanged
// for the default buffer and use a wrapped half-offset for other tuning sizes.
constexpr size_t SynthFarVector(size_t j, size_t vectors) {
  const size_t half = vectors / 2;
  if ((vectors & (vectors - 1)) == 0) return j ^ half;
  return j < half ? j + half : j - half;
}

// 128-bit kernels (P056): first vector of the 4-vector group the far cursor
// swaps in block j. The cursor advances four vectors per block, so every block
// streams two new 64-byte lines from the opposite buffer half instead of
// swapping the previous block's pair back. The group is 4-aligned and in
// bounds for every supported vector count (a multiple of 256).
constexpr size_t SynthFarGroup4(size_t j, size_t vectors) {
  return SynthFarVector((4 * j) % vectors, vectors);
}

// Logged once per run and by --perf-stats so a power log names its fill.
constexpr const char *SYNTH_FAR_FILL_DESC =
    "far fill: 128-bit 4-vector stream (P056), wide kernels re/im pair (P045)";

// Butterfly constants: w = e^{i} / sqrt(2), k = 1 / sqrt(2).
// The 2x2 butterfly [[k, w], [-k, w]] is unitary because |w| = k.
constexpr double SYNTH_TW_RE = 0.38205142437008976;
constexpr double SYNTH_TW_IM = 0.5950098395293859;
constexpr double SYNTH_SCALE = 0.7071067811865475;

// Optional diagnostics (self-test / perf-stats only; nullptr in production).
struct KernelDiag {
  double energyIn = 0.0;    // sum of squares of the buffer before the run
  double energyOut = 0.0;   // ... and after (unitary => equal up to rounding)
  double maxAbs = 0.0;      // largest |value| after the run
  uint64_t nonFinite = 0;   // count of inf/NaN values after the run
  uint64_t blocks = 0;      // radix-4 blocks executed
  bool aborted = false;     // stopped early by quit/preemption
  // Fault injection (self-test, SimdMixKernel): `flipXor` is applied to buffer
  // word `flipWord` before pass `flipPass`; 0 = off.
  uint64_t flipXor = 0, flipPass = 0;
  size_t flipWord = 0;
};

// Fixed radix-4 blocks per complexity unit. Rounds/buffer/compiler changes alter
// time per unit and benchmark scores; report cost with --perf-stats when tuning.
#ifndef SYNTH_BLOCKS_SSE2
#define SYNTH_BLOCKS_SSE2 300
#endif
#ifndef SYNTH_BLOCKS_AVX2
#define SYNTH_BLOCKS_AVX2 300
#endif
#ifndef SYNTH_BLOCKS_AVX512
#define SYNTH_BLOCKS_AVX512 200
#endif
#ifndef SIMD_MIX_BLOCKS
#define SIMD_MIX_BLOCKS 300     // blocks per complexity unit, for jobs about as long as avx2
#endif
#ifndef SYNTH_BLOCKS_GENERIC
#define SYNTH_BLOCKS_GENERIC 300
#endif

// Built-in results (seed 42, VERIFY_COMPLEXITY) hold for these settings only.
constexpr bool DEFAULT_SYNTH_KERNELS = SYNTH_BUF_KIB == 512 && SYNTH_ROUNDS == 1 && SYNTH_BLOCKS_SSE2 == 300 &&
                                       SYNTH_BLOCKS_AVX2 == 300 && SYNTH_BLOCKS_AVX512 == 200;
// Of instruction sets the development computer lacks: taken from the portable
// build of the kernels, which every --self-test compares (SelfTestReference.cpp).
constexpr uint64_t GOLDEN_AVX512 = 0xb96f7e7199cdefe8ull;
constexpr uint64_t GOLDEN_NEON = 0xeb37bddcca0f5194ull;

uint64_t SynthKernel128(uint64_t seed, int complexity, KernelDiag *diag);
uint64_t SynthKernelAVX2(uint64_t seed, int complexity, KernelDiag *diag);
uint64_t SynthKernelAVX512(uint64_t seed, int complexity, KernelDiag *diag);

// Mixed SIMD kernel (SimdMix.cpp): single precision, integer and shuffle
// instructions. AVX2 only; elsewhere the 128-bit kernel runs instead.
uint64_t SimdMixKernel(uint64_t seed, int complexity, KernelDiag *diag);

// Shared (ISA-independent) helpers used by every kernel.
double *GetSynthBuffer();
void SynthFill(double *buf, size_t n, uint64_t seed);
double SynthEnergy(const double *buf, size_t n);
void SynthFinishDiag(const double *buf, size_t n, KernelDiag *diag);
uint64_t SynthChecksum(const double *buf, size_t n, const uint64_t g[8]);

// ---------------------------------------------------------------------------
// Job context (thread-local) — consumed by stop checks and crash reports.
// ---------------------------------------------------------------------------
struct JobContext {
  int worker = -1;            // worker slot (-1 = main/other thread)
  int lp = -1;                // logical CPU the thread is pinned to
  int workload = 0;           // WorkloadType or 100 (decompress)
  uint64_t seed = 0;
  int complexity = 0;
  bool preemptible = false;   // abort when this worker's role changes
  WorkerRole role = WorkerRole::Idle;
  uint32_t gen = 0;           // assignment generation seen at job start
  bool stopped = false;       // sticky: job was stopped early
  uint64_t pulsePeriod = 0;   // dynamic pulse pattern (PulseNow ticks), 0 = off
  uint64_t pulseOn = 0;
  uint64_t pulseEpoch = 0;
  Worker *slot = nullptr;     // pool workers: progress and job shown to other threads
};
// True while `now` lies in the on-window of a synchronized duty cycle.
inline bool PulseOnWindow(uint64_t now, uint64_t epoch, uint64_t period, uint64_t on) {
  return period == 0 || (now - epoch) % period < on;
}
constexpr int JOB_WORKLOAD_DECOMPRESS = 100;
constexpr int JOB_WORKLOAD_RAM = 101;
constexpr int JOB_WORKLOAD_IO = 102;
constexpr int JOB_WORKLOAD_STREAM = 103; // stream slot: decompression + async verified reads
constexpr int JOB_WORKLOAD_HANDOFF = 104; // frame load: packets passed between cores

JobContext &CurrentJob();
// Name of a WorkloadType (as for --isa) or JOB_WORKLOAD_* value.
const char *WorkloadCliName(int workload);
// Current job of a pool worker in words, for reports from other threads.
std::wstring DescribeWorkerJob(const Worker &w);

// True when the current job must stop: global quit, or (for preemptible
// worker jobs) the work assignment changed so this worker's role differs.
// Sticky per job. Cheap: one relaxed load in the common case. Dynamic
// patterns act here too: a paused assignment parks the job in place (resumes
// unchanged), a pulse pattern pause-spins through the off-windows.
bool StopRequested();

// Realistic V5 diagnostics (self-test / perf-stats only; nullptr in jobs).
enum SimV5Phase {
  kPhaseRead, kPhaseLower, kPhaseCombine, kPhaseCse, kPhaseDce, kPhaseSchedule, kPhaseIsel,
  kPhaseMSched, kPhaseRegAlloc, kPhaseEmit, kSimV5Phases
};
constexpr const char *kSimV5PhaseNames[kSimV5Phases] = {
    "read", "lower", "combine", "dom+cse", "dce", "schedule", "isel", "msched", "regalloc", "emit"};
struct SimV5Diag {
  uint64_t functions = 0, nodes = 0;    // compiled shaders / SSA values (incl. constants)
  uint64_t blocks = 0, phis = 0;        // basic blocks / phi nodes read
  uint64_t bitsRead = 0;                // bitstream bits decoded
  uint64_t combined = 0, folded = 0;    // combine handler calls / constant folds
  uint64_t peepholes = 0, cseHits = 0;  // pattern rewrites / merged duplicates
  uint64_t dead = 0, spills = 0;        // DCE kills / register spills
  uint64_t internHits = 0, emittedBytes = 0;
  uint64_t domIters = 0, liveVisits = 0; // dominator passes / liveness block visits
  uint64_t liveBits = 0, schedMoved = 0; // liveness set bits / reordered instructions
  uint64_t branchesFolded = 0, deadBlocks = 0; // dead control flow
  uint64_t optIters = 0;                // middle-end loop iterations
  uint64_t lowered = 0, divIters = 0;   // lowering rewrites / divergence sweeps
  uint64_t uniform = 0;                 // uniform (scalar-encoded) ALU instructions
  uint64_t slotsReused = 0, slotsExhausted = 0; // node allocator: free-list hits / budget misses
  uint64_t mapRehashes = 0;             // DenseMap growth (constant uniquing)
  uint64_t livePeak = 0, liveInSum = 0; // largest / summed machine block live-in set (diag runs)
  uint64_t liveBlocks = 0;              // machine blocks those sums cover (diag runs)
  uint64_t classMask = 0;               // shader size classes compiled (bit c; diag runs)
  uint64_t readErrors = 0;              // corpus decode failures (must stay 0)
  uint64_t irErrors = 0;                // ValidateIr findings (diagnostic runs; must stay 0)
  uint64_t arenaPeak = 0, arenaCap = 0, arenaOverflows = 0;
  uint64_t corpusShaders = 0;
  uint64_t machInsts = 0, unselected = 0;       // selected machine instructions / IR ops without a pattern
  uint64_t literals = 0, copies = 0;            // literal constants / copies from phis and vectors
  uint64_t copiesCoalesced = 0, swaps = 0;      // copies removed by allocation / swap cycles
  uint64_t waitcnts = 0, waitIters = 0;         // s_waitcnt inserted / wait-state sweeps
  uint64_t sgprPeak = 0, vgprPeak = 0;          // registers per shader (max)
  uint64_t machErrors = 0;                      // ValidateMachine findings (diag; must stay 0)
  uint64_t loops = 0, licmHoisted = 0;          // natural loops analyzed / invariant instructions hoisted
  uint64_t loopsUnrolled = 0, unrolledNodes = 0; // fully unrolled loops / cloned body instructions
  uint64_t divergentIfs = 0, divergentLoops = 0; // exec-mask lowered branches / loops
  uint64_t cfFallback = 0;                      // divergent branches without structure (any-lane branch)
  uint64_t moptConsts = 0, moptMods = 0;        // machine optimizer: inline constants / source modifiers
  uint64_t moptCombines = 0, moptCopies = 0, moptDead = 0; // combined / propagated / removed
  uint64_t macConverted = 0;                    // v_mad_f32 encoded as v_mac_f32 (tied)
  uint64_t nameRehashes = 0;                    // symbol-table StringMap growth
  uint64_t vnHits = 0;                          // machine value numbering: duplicates removed
  uint64_t cacheLookups = 0, cacheHits = 0, cacheMismatches = 0; // per-thread pipeline cache index
  uint64_t heapAllocs = 0, heapPages = 0;       // thread heap activity (allocations / pages)
  uint64_t instPoolPeak = 0;                    // largest instruction pool use of one compile (bytes)
  uint64_t demandSgprPeak = 0, demandVgprPeak = 0; // register demand (max over shaders, dwords)
  uint64_t wavesSum = 0;                        // occupancy (waves per SIMD) summed over shaders
  uint64_t mschedMoved = 0, mschedDistance = 0, mschedScanned = 0; // machine scheduler: loads moved / slots / visited
  uint64_t spillsSgpr = 0;                      // spilled SGPR temporaries (of `spills`)
  uint64_t spillStores = 0, spillReloads = 0;   // spill code: scratch stores / v_writelane, loads / v_readlane
  uint64_t spillRounds = 0;                     // extra allocation rounds after rewriting spills
  uint64_t scratchPeak = 0, laneSlotsPeak = 0;  // per shader: scratch dwords per lane / SGPR lane slots
  uint64_t spillFailures = 0, spillErrors = 0;  // diag (must stay 0): unspillable pressure / bad slot reads
  uint64_t spillOffsetOverflow = 0;             // scratch offsets beyond MUBUF's 12 bits (must stay 0)
  uint64_t corpusValues = 0, corpusUnused = 0; // generated values / values without a use
  uint64_t phaseNs[kSimV5Phases] = {};  // wall time per phase
  bool aborted = false;
};
uint64_t RunRealisticCompilerSimV5Diag(uint64_t seed, int complexity, SimV5Diag *diag);
// Compiles every corpus shader once (self-test: decode and arena-bound check).
uint64_t RunRealisticCompilerSimV5AllShaders(SimV5Diag *diag);
// Machine back end on hand-built code (encodings, s_waitcnt): failed-check bits.
uint32_t RunRealisticCompilerSimV5MachineTest();
// Code replicas of the hot V5 workers (0 when block keys miss a replica).
uint32_t RealisticV5CodeReplicas();
// Register demand and machine scheduler on hand-built code: failed-check bits.
uint32_t RunRealisticCompilerSimV5SchedTest();
// Spilling on hand-built code above both register files (spill code,
// slot sharing, simulated register contents): failed-check bits.
uint32_t RunRealisticCompilerSimV5SpillTest();
// Loop unrolling on a hand-built counted loop (values leaving the loop, exit
// phis): failed-check bits.
uint32_t RunRealisticCompilerSimV5LoopTest();
// Thread heap, StringMap, DenseMap32 and SHA-1 on known inputs: failed-check bits.
uint32_t RunRealisticCompilerSimV5AllocTest();
// Worker loop: WaitForRole admitted this worker with `role` at assignment
// generation `gen`. Jobs of that admission revalidate it when they begin.
void AdmitWork(WorkerRole role, uint32_t gen);
// Revalidates the admission before work starts: parks while the assignment is
// paused, returns false (job stopped) if the role changed or on quit.
bool JobAdmitted();
// Marks the start of a job on the calling thread (includes JobAdmitted; a
// revoked admission leaves the job stopped before it computes anything).
void BeginJob(int workload, uint64_t seed, int complexity);
