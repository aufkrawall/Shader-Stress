// SelfTestV5.cpp - --self-test units for the realistic V5 compiler model:
// determinism, cross-compiler golden checksums (incl. the scalar-sim golden
// job), unit tests of the machine back end, pass statistics, the whole
// corpus and the benchmark workload revision fingerprint. A few seconds of
// single-threaded compiles, no stress workers.
#include "core/Common.h"
#include "workloads/Workloads.h"
#include <iostream>
#include <string>
#include <thread>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

// SelfTestBench.cpp: benchmark workload revision fingerprint.
void TestBenchWorkloadRevision(SelfCheckFn fn, uint64_t v5Golden, uint64_t corpusGolden,
                               uint64_t simGolden);

namespace {
std::string Hex(uint64_t v) { return ToNarrow(FmtHex64(v)); }

std::string SimV5Stats(const SimV5Diag &d) {
  return "functions=" + std::to_string(d.functions) + " nodes=" + std::to_string(d.nodes) +
         " blocks=" + std::to_string(d.blocks) + " phis=" + std::to_string(d.phis) +
         " folded=" + std::to_string(d.folded) + " cse=" + std::to_string(d.cseHits) +
         " dead=" + std::to_string(d.dead) + " spills=" + std::to_string(d.spills) +
         " moved=" + std::to_string(d.schedMoved) + " optIters=" + std::to_string(d.optIters) +
         " lowered=" + std::to_string(d.lowered) + " uniform=" + std::to_string(d.uniform) +
         " divIters=" + std::to_string(d.divIters) +
         " branchesFolded=" + std::to_string(d.branchesFolded) +
         " readErrors=" + std::to_string(d.readErrors) + " irErrors=" + std::to_string(d.irErrors) +
         " arena=" + std::to_string(d.arenaPeak) + "/" + std::to_string(d.arenaCap) +
         " minsts=" + std::to_string(d.machInsts) + " literals=" + std::to_string(d.literals) +
         " copies=" + std::to_string(d.copies) + " coalesced=" + std::to_string(d.copiesCoalesced) +
         " swaps=" + std::to_string(d.swaps) + " waitcnts=" + std::to_string(d.waitcnts) +
         " sgprs=" + std::to_string(d.sgprPeak) + " vgprs=" + std::to_string(d.vgprPeak) +
         " unselected=" + std::to_string(d.unselected) + " machErrors=" + std::to_string(d.machErrors) +
         " liveIn=" + std::to_string(d.liveInSum) + "/" + std::to_string(d.liveBlocks) + "/" +
         std::to_string(d.livePeak) +
         " bytes=" + std::to_string(d.emittedBytes) + " loops=" + std::to_string(d.loops) +
         " licm=" + std::to_string(d.licmHoisted) + " unrolled=" + std::to_string(d.loopsUnrolled) +
         "/" + std::to_string(d.unrolledNodes) + " divIfs=" + std::to_string(d.divergentIfs) +
         " divLoops=" + std::to_string(d.divergentLoops) + " cfFallback=" + std::to_string(d.cfFallback) +
         " mopt=" + std::to_string(d.moptConsts) + "/" + std::to_string(d.moptMods) + "/" +
         std::to_string(d.moptCombines) + "/" + std::to_string(d.moptCopies) + "/" + std::to_string(d.moptDead) +
         " mac=" + std::to_string(d.macConverted) + " vn=" + std::to_string(d.vnHits) +
         " cache=" + std::to_string(d.cacheLookups) + "/" + std::to_string(d.cacheHits) + "/" +
         std::to_string(d.cacheMismatches) + " heap=" + std::to_string(d.heapAllocs) + "/" + std::to_string(d.heapPages) +
         " pool=" + std::to_string(d.instPoolPeak) + " demand=" + std::to_string(d.demandSgprPeak) + "/" +
         std::to_string(d.demandVgprPeak) + " waves=" + std::to_string(d.wavesSum) +
         " msched=" + std::to_string(d.mschedMoved) + "/" + std::to_string(d.mschedDistance) + "/" +
         std::to_string(d.mschedScanned) + " spill=" + std::to_string(d.spillsSgpr) + "s/" +
         std::to_string(d.spillStores) + "st/" + std::to_string(d.spillReloads) + "ld/" +
         std::to_string(d.spillRounds) + "r scratch=" + std::to_string(d.scratchPeak) +
         " lanes=" + std::to_string(d.laneSlotsPeak) + " spillErrors=" + std::to_string(d.spillErrors) + "/" +
         std::to_string(d.spillFailures) + "/" + std::to_string(d.spillOffsetOverflow);
}

void TestRealisticV5(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  // V5 compiler model (scalar-sim except in *-simv3 builds); a few
  // ms single-threaded. The fixed checksum pins cross-compiler bit identity,
  // the pass statistics guard against a degenerate (non-compiler-like) mix.
  const uint64_t a = RunRealisticCompilerSimV5Diag(7, 300, nullptr);
  Check(a == RunRealisticCompilerSimV5Diag(7, 300, nullptr), "realistic V5 deterministic");
  // Regression: results must not depend on what the thread compiled before
  // (stale arena memory); paired cross-core verification relies on it.
  const uint64_t x = RunRealisticCompilerSimV5Diag(1234, 20000, nullptr);
  RunRealisticCompilerSimV5Diag(99, 30000, nullptr);
  Check(x == RunRealisticCompilerSimV5Diag(1234, 20000, nullptr),
        "realistic V5 independent of the thread's previous jobs");
  // Regression: a fresh thread starts with empty machine-IR buffers that grow
  // during large compiles (a reference into a growing vector once crashed the
  // benchmark; ASan builds flag such reads). Results must match a warm thread.
  uint64_t fresh = 0;
  std::thread([&] { // like a worker thread: FTZ/DAZ first (folding is IEEE-exact under that mode)
    SetFpuFlushMode();
    fresh = RunRealisticCompilerSimV5Diag(5, 16000, nullptr);
  }).join();
  Check(fresh == RunRealisticCompilerSimV5Diag(5, 16000, nullptr),
        "realistic V5 large compile on a fresh thread matches a warm thread");
  Check(a != RunRealisticCompilerSimV5Diag(8, 300, nullptr), "realistic V5 seed-sensitive");
  Check(a != RunRealisticCompilerSimV5Diag(7, 301, nullptr), "realistic V5 complexity-sensitive");
  const uint64_t golden = RunRealisticCompilerSimV5Diag(42, 1000, nullptr);
  Check(golden == 0xe595f2d2a7ac91f4ull, "realistic V5 golden checksum (all compilers)", Hex(golden));
  // The scalar-sim golden job (periodic golden checks) reaches every shader
  // size class and spills registers; the (42, 1000) job above compiles only
  // the two smallest classes and never spills.
  SimV5Diag gd;
  const uint64_t simGolden = RunRealisticCompilerSimV5Diag(SIM_GOLDEN_SEED, SIM_GOLDEN_COMPLEXITY, &gd);
  Check(simGolden == 0xe560917093a72630ull && simGolden == RunRealisticCompilerSimV5Diag(SIM_GOLDEN_SEED, SIM_GOLDEN_COMPLEXITY, nullptr) &&
            gd.classMask == 0x3F && gd.spills > 0 && gd.spillReloads > 0 && gd.spillFailures == 0 &&
            gd.spillErrors == 0 && gd.machErrors == 0 && gd.irErrors == 0,
        "realistic V5 golden job: every size class, real spill code, pinned checksum (all compilers)",
        Hex(simGolden) + " classes " + Hex(gd.classMask) + " spills " + std::to_string(gd.spills));
  const uint32_t at = RunRealisticCompilerSimV5AllocTest();
  Check(at == 0, "realistic V5 thread heap, monotonic buffer, StringMap, DenseMap32, SHA-1 (FIPS 180-1 vectors)",
        "failed checks " + std::to_string(at));
  const uint32_t mt = RunRealisticCompilerSimV5MachineTest();
  Check(mt == 0, "realistic V5 machine code: GFX9 encodings (MUBUF/VOP2/VOP3/SOPP), s_waitcnt vmcnt(0)",
        "failed checks " + std::to_string(mt));
  // Hot workers run from address-distinct copies (code footprint of a real
  // compiler); the golden checksum above proves the copies compute the same.
  const uint32_t replicas = RealisticV5CodeReplicas();
  Check(replicas == 8, "realistic V5 code replicas: 8 copies, every one reached by block indices",
        std::to_string(replicas));
  const uint32_t sc = RunRealisticCompilerSimV5SchedTest();
  Check(sc == 0, "realistic V5 register demand + scheduler: SMEM/VMEM hoisting, dependencies, exec, occupancy limit",
        "failed checks " + std::to_string(sc));
  // Regression: a full register file used to leave temporaries without a
  // register (encoded as s0 / v0, no spill code); now they are stored after
  // the definition and reloaded before every use (scratch for VGPRs, linear
  // VGPR lanes for SGPRs).
  const uint32_t sp = RunRealisticCompilerSimV5SpillTest();
  Check(sp == 0, "realistic V5 spilling: scratch / lane spill code, slot reuse, simulated register contents, encodings",
        "failed checks " + std::to_string(sp));
  // Regression (review of 7917db4): unrolling left exit-block phis on the
  // first iteration's copy; structural IR validation cannot see that.
  const uint32_t lt = RunRealisticCompilerSimV5LoopTest();
  Check(lt == 0, "realistic V5 loop unroll: exit phis and users read the last iteration's values",
        "failed checks " + std::to_string(lt));
  SimV5Diag d;
  RunRealisticCompilerSimV5Diag(11, 4000, &d);
  const double n = d.nodes ? (double)d.nodes : 1.0;
  // DXIL arrives optimized: folding comes from specialization constants only,
  // CSE finds lowering redundancies, most passes sweep without progress.
  const bool sane = d.functions >= 1 && d.nodes >= 7000 && !d.aborted && d.readErrors == 0 &&
                    d.irErrors == 0 &&
                    d.folded / n < 0.10 && d.cseHits / n > 0.005 && d.cseHits / n < 0.10 &&
                    d.dead / n > 0.05 && d.dead / n < 0.40 && d.spills / n < 0.10 &&
                    d.internHits > 0 && d.blocks * 8 < d.nodes && d.phis > 0 &&
                    d.schedMoved > 0 && d.optIters >= 2 * d.functions &&
                    d.liveVisits >= d.blocks && d.emittedBytes > d.nodes &&
                    d.lowered / n > 0.001 && d.lowered / n < 0.20 && d.uniform > 0 &&
                    d.uniform / n < 0.5 && d.divIters >= 2 * d.functions &&
                    // machine code (GFX9-like): selection, waits, copies, registers
                    d.machErrors == 0 && d.unselected == 0 && d.machInsts > d.nodes / 2 &&
                    d.waitcnts > 0 && d.literals > 0 && d.copies > 0 && d.swaps > 0 &&
                    d.vgprPeak > 8 && d.sgprPeak > 8 && d.sgprPeak <= 101 && d.vgprPeak <= 256 &&
                    d.spills * 100 < d.machInsts && d.spillFailures == 0 && d.spillErrors == 0 &&
                    // ACO-style back end: demand-bounded load scheduling, occupancy, instruction pool
                    // (instructions no longer come from the thread heap: P069 scattered them)
                    d.mschedMoved > 0 && d.mschedScanned >= d.mschedDistance &&
                    d.wavesSum >= d.functions && d.wavesSum <= 10 * d.functions &&
                    d.demandVgprPeak > 8 && d.instPoolPeak >= 64 * d.machInsts / d.functions / 2 &&
                    d.heapAllocs < d.machInsts / 4 &&
                    // liveness diagnostics are populated (were never written before)
                    d.liveBlocks > 0 && d.liveInSum > 0 && d.livePeak > 0 &&
                    d.livePeak * d.liveBlocks >= d.liveInSum;
  Check(sane, "realistic V5 pass statistics are compiler-like", SimV5Stats(d));
  std::cout << "[INFO] realistic V5 statistics: " << SimV5Stats(d) << "\n";
  // Every corpus shader decodes and fits the arena bound (overflow = memory
  // corruption in the benchmark).
  SimV5Diag all;
  const uint64_t corpusGolden = RunRealisticCompilerSimV5AllShaders(&all);
  // The (42, 1000) golden above compiles no shader that spills; this one pins
  // the spill code of the corpus's large shaders across compilers too.
  Check(corpusGolden == 0x043733173e3ac8efull, "realistic V5 corpus golden checksum incl. spilling shaders (all compilers)",
        Hex(corpusGolden));
  Check(all.readErrors == 0 && all.irErrors == 0 && all.arenaOverflows == 0 && all.arenaPeak <= all.arenaCap &&
            all.functions >= all.corpusShaders / 32 && all.corpusShaders >= 4000 &&
            all.branchesFolded > 0 && all.deadBlocks > 0 && all.machErrors == 0 && all.unselected == 0 &&
            // spilled shaders get real spill code; every reload reads its slot
            all.spills > 0 && all.spillsSgpr > 0 && all.spillStores >= all.spills &&
            all.spillReloads >= all.spills && all.spillFailures == 0 && all.spillErrors == 0 &&
            all.spillOffsetOverflow == 0,
        "realistic V5 corpus: every shader decodes, IR validates, arena bound holds, spec constants fold branches",
        SimV5Stats(all));
  // Regression: the generator once dropped values (pending overflow, if-arm
  // results, i32/i1 leftovers): 78% of the IR died in the driver's DCE.
  Check(all.corpusValues > 0 && all.corpusUnused * 1000 < all.corpusValues,
        "realistic V5 corpus: generated DXIL has no dead code (< 0.1% unused values)",
        std::to_string(all.corpusUnused) + "/" + std::to_string(all.corpusValues));
  std::cout << "[INFO] realistic V5 corpus statistics: " << SimV5Stats(all) << "\n";
  TestBenchWorkloadRevision(check, golden, corpusGolden, simGolden);
}

} // namespace

void RunV5SelfTests(SelfCheckFn check) { TestRealisticV5(check); }
