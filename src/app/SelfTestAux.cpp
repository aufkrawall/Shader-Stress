// SelfTestAux.cpp - --self-test units for the worker-slot planner and the RAM /
// I/O testers (pattern helpers, interleaved random-read chains, a tiny I/O
// streamer round trip). Single-threaded, a few MiB, well under a second.
#include "engine/AuxStress.h"
#include "engine/Scheduler.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <string>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
std::string Describe(const WorkAssignment &a) {
  return "offset " + std::to_string(a.offset) + " comps " + std::to_string(a.comps) +
         " decomp " + std::to_string(a.decomp) + " io " + std::to_string(a.io) + " ram " +
         std::to_string(a.ram);
}

bool FileExists(const std::wstring &path) {
#ifdef PLATFORM_WINDOWS
  return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
#else
  return access(ToNarrow(path).c_str(), F_OK) == 0;
#endif
}

void TestSlotPlanner(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  WorkAssignment a;
  a.offset = 1;
  a.comps = 2;
  a.decomp = 1;
  a.io = true;
  a.ram = 2;
  Check(WorkAssignment::Unpack(a.Pack()) == a && a.Active() == 6,
        "slots: assignment pack/unpack keeps io + RAM count", Describe(a));
  Check(RoleOf(0, a) == WorkerRole::Idle && RoleOf(1, a) == WorkerRole::Compute &&
            RoleOf(2, a) == WorkerRole::Compute && RoleOf(3, a) == WorkerRole::Decompress &&
            RoleOf(4, a) == WorkerRole::Stream && RoleOf(5, a) == WorkerRole::Ram &&
            RoleOf(6, a) == WorkerRole::Ram && RoleOf(7, a) == WorkerRole::Idle,
        "slots: compute, decompress, stream, RAM roles in slot order");
  Check(RamTesterIndexOf(5, a) == 0 && RamTesterIndexOf(6, a) == 1 &&
            RamTesterIndexOf(4, a) == -1 && RamTesterIndexOf(7, a) == -1,
        "slots: RAM tester index per slot");

  // 16 logical CPUs, steady request: aux roles take slots, nothing oversubscribed.
  WorkAssignment s = PlanWork(16, 2, 12, 4, true, true, 0, false);
  Check(s.comps == 9 && s.decomp == 4 && s.io && s.ram == 2 && s.Active() == 16,
        "slots: 16 CPUs steady = 9 compute + 4 decompress + stream + 2 RAM", Describe(s));
  WorkAssignment tiny = PlanWork(2, 1, 1, 1, true, true, 0, false);
  Check(tiny.comps == 1 && tiny.decomp == 0 && tiny.io && tiny.ram == 0 && tiny.Active() == 2,
        "slots: 2 slots keep one compute worker, then the I/O stream", Describe(tiny));
  WorkAssignment tinyRam = PlanWork(2, 1, 1, 1, false, true, 0, false);
  Check(tinyRam.comps == 1 && tinyRam.ram == 1 && !tinyRam.io,
        "slots: 2 slots without I/O run one RAM tester", Describe(tinyRam));
  WorkAssignment one = PlanWork(1, 1, 0, 1, true, true, 0, false);
  Check(one.Active() == 1 && one.decomp == 1 && !one.io && one.ram == 0,
        "slots: a single slot never loses its worker to aux roles", Describe(one));
  WorkAssignment noDec = PlanWork(8, 2, 3, 2, false, false, 0, true);
  Check(noDec.comps == 5 && noDec.decomp == 0, "slots: --no-decompress folds into compute",
        Describe(noDec));
  WorkAssignment off = PlanWork(16, 2, 1, 0, false, false, 99, false);
  Check(off.offset == 15 && off.Active() == 1, "slots: offset clamped into the pool",
        Describe(off));

  // Property sweep: never more roles than slots, the window stays inside the
  // pool, a worker survives whenever one was requested, and aux roles are
  // only dropped when the pool is too small.
  bool ok = true;
  std::string bad;
  for (int slots = 1; slots <= 20 && ok; ++slots) {
    const int ramWanted = RamThreadCountFor(slots);
    for (int c = 0; c <= slots + 2 && ok; ++c)
      for (int d = 0; d <= 3 && ok; ++d)
        for (int f = 0; f < 4 && ok; ++f)
          for (int o = 0; o <= slots + 1 && ok; o += 3) {
            const bool io = f & 1, ram = (f & 2) != 0;
            WorkAssignment p = PlanWork(slots, ramWanted, c, d, io, ram, o, false);
            const int need = c + d + (io ? 1 : 0) + (ram ? ramWanted : 0);
            ok = p.Active() <= slots && p.offset + p.Active() <= slots &&
                 (c + d == 0 || p.comps + p.decomp >= 1) &&
                 (need > slots || (p.io == io && p.ram == (ram ? ramWanted : 0) &&
                                   p.comps == c && p.decomp == d));
            if (!ok)
              bad = "slots " + std::to_string(slots) + " req " + std::to_string(c) + "/" +
                    std::to_string(d) + " f" + std::to_string(f) + " -> " + Describe(p);
          }
  }
  Check(ok, "slots: planner sweep (no oversubscription, aux only dropped when short)", bad);
}

void TestRandomChains(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  std::vector<uint64_t> buf(4096);
  FillPattern(buf.data(), buf.size(), 0, 9, 0);
  size_t n = 0;
  // Wrong pass seed: every read mismatches, so the count equals the reads done.
  for (uint64_t steps : {5ull, 16ull, 1000ull, 4099ull}) {
    size_t got = RandomVerify(buf.data(), buf.size(), 0, 10, 0, steps, 77, nullptr, 0, &n);
    Check(got == steps, "ram: random verify performs exactly `steps` reads across chains",
          std::to_string(got) + " of " + std::to_string(steps));
  }
  Check(RandomVerify(buf.data(), buf.size(), 0, 9, 0, 65536, 77, nullptr, 0, &n) == 0,
        "ram: interleaved chains clean");
  buf[3001] ^= 1ull << 40;
  PatternError rec[2];
  n = 0;
  size_t hits = RandomVerify(buf.data(), buf.size(), 0, 9, 0, 65536, 77, rec, 2, &n);
  Check(hits > 0 && n > 0 && rec[0].index == 3001 && (rec[0].expected ^ rec[0].actual) == (1ull << 40),
        "ram: interleaved chains locate a flipped word", std::to_string(hits));
  Check(RamRandomStepsFor(1ull << 30) == (1ull << 25) && RamRandomStepsFor(1024) == 4096,
        "ram: random reads per pass (words/32, min 4096)");
}

// Regression: VerifyPattern re-read a chunk after a hit and returned 0 when
// the re-read was clean, so a fault that showed in one read only was lost.
// The scan buffer carries the fault, the re-scan buffer is the clean memory.
void TestTransientRead(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t base = 77, seed = 0x5EED;
  std::vector<uint64_t> clean(8 * RAM_VERIFY_BLOCK_WORDS), scan; // 4096 words
  FillPattern(clean.data(), clean.size(), base, seed, ~0ull);
  scan = clean;
  scan[1234] ^= (1ull << 5) | (1ull << 63);
  PatternError rec[4];
  size_t n = 0;
  size_t bad = VerifyPattern(scan.data(), scan.size(), base, seed, ~0ull, rec, 4, &n, clean.data());
  Check(bad == 1 && n == 1 && rec[0].transient && rec[0].index == base + 1024 &&
            (rec[0].expected ^ rec[0].actual) == ((1ull << 5) | (1ull << 63)),
        "ram: one-read fault reported as a transient error (block offset + flipped-bit mask)",
        std::to_string(bad) + " error(s)");
  // Fault stored in memory, plus one more bit seen only by the first read:
  // the stored word is located, the extra bit is a transient error.
  std::vector<uint64_t> stored = clean;
  stored[3000] ^= 1ull << 9;
  scan = stored;
  scan[3000] ^= 1ull << 10;
  n = 0;
  bad = VerifyPattern(scan.data(), scan.size(), base, seed, ~0ull, rec, 4, &n, stored.data());
  Check(bad == 2 && n == 2 && !rec[0].transient && rec[0].index == base + 3000 &&
            (rec[0].expected ^ rec[0].actual) == (1ull << 9) && rec[1].transient &&
            rec[1].index == base + (3000 / RAM_VERIFY_BLOCK_WORDS) * RAM_VERIFY_BLOCK_WORDS &&
            rec[1].actual == (1ull << 10),
        "ram: stored fault located, extra first-read bits reported as transient",
        std::to_string(bad) + " error(s)");
  n = 0;
  Check(VerifyPattern(clean.data(), clean.size(), base, seed, ~0ull, rec, 4, &n) == 0 && n == 0,
        "ram: clean blocks verify without a re-read error");
}

// Write-side stress (improvement plan C2): fill variants, random-order
// inversion, write-then-read burst, pass phase order. Arithmetic on small
// buffers; no tester threads.
void TestRamWritePhases(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t base = 4096, seed = 0xC0FFEE;
  std::vector<uint64_t> buf(1000 * RAM_LINE_WORDS); // 1000 lines: not a power of two
  size_t n = 0;
  PatternError rec[4];
  bool fills = true;
  for (uint64_t inv : {(uint64_t)0, ~(uint64_t)0}) {
    for (RamFill mode : {RamFill::Ascending, RamFill::DescendingStream}) {
      std::fill(buf.begin(), buf.end(), 0x5555);
      FillPatternMode(buf.data(), buf.size(), base, seed, inv, mode);
      n = 0;
      fills &= VerifyPattern(buf.data(), buf.size(), base, seed, inv, nullptr, 0, &n) == 0;
    }
  }
  Check(fills && RamFillFor(0) == RamFill::Ascending && RamFillFor(1) == RamFill::DescendingStream,
        "ram: ascending and descending streaming fills write the same pattern");

  bool coprime = true;
  for (uint64_t lines : {1ull, 2ull, 3ull, 1000ull, 1024ull, 30030ull, 1ull << 28})
    for (uint64_t a = RamCoprimeStep(lines), b = lines; lines > 1 && b;) {
      const uint64_t t = a % b;
      a = b;
      b = t;
      if (!b) coprime &= a == 1;
    }
  Check(coprime && RamCoprimeStep(1000) > 500 && RamCoprimeStep(1000) < 700,
        "ram: inversion stride is coprime with the line count (~0.618 x lines)");

  // Every line inverted exactly once (a second visit would undo it and be
  // flagged), resumable across slices, and a fault before the inversion is
  // located at its word.
  FillPattern(buf.data(), buf.size(), base, seed, 0);
  buf[777 * RAM_LINE_WORDS + 3] ^= 1ull << 33;
  const uint64_t step = RamCoprimeStep(1000);
  uint64_t pos = 0;
  n = 0;
  size_t bad = InvertLinesRandomOrder(buf.data(), 1000, base, seed, 0, step, &pos, 300, rec, 4, &n);
  bad += InvertLinesRandomOrder(buf.data(), 1000, base, seed, 0, step, &pos, 700, rec, 4, &n);
  size_t m = 0;
  Check(bad == 1 && n == 1 && rec[0].index == base + 777 * RAM_LINE_WORDS + 3 &&
            (rec[0].expected ^ rec[0].actual) == (1ull << 33) && pos == 0 &&
            VerifyPattern(buf.data(), buf.size(), base, seed, ~(uint64_t)0, nullptr, 0, &m) == 0,
        "ram: random-order inversion visits every line once (resumable) and locates a fault",
        std::to_string(bad) + " error(s), pos " + std::to_string(pos));

  std::fill(buf.begin(), buf.end(), ~(uint64_t)0);
  n = 0;
  Check(BurstWriteVerify(buf.data(), buf.size(), base, seed, 0, rec, 4, &n) == 0 && n == 0 &&
            VerifyPattern(buf.data(), buf.size(), base, seed, 0, nullptr, 0, &m) == 0,
        "ram: write-then-read burst writes and verifies the pattern block by block");

  RamPhase even[kRamPhases], odd[kRamPhases];
  const int ne = RamPassPhases(0, even), no = RamPassPhases(1, odd);
  const int want = RamHasStreamingStores() ? 6 : 5;
  Check(ne == want && no == want && even[0] == RamPhase::Fill && even[1] == RamPhase::Verify &&
            even[2] == RamPhase::Random && odd[1] == RamPhase::Random && odd[2] == RamPhase::Verify &&
            even[3] == RamPhase::Invert && even[4] == RamPhase::Complement &&
            (!RamHasStreamingStores() || odd[5] == RamPhase::Burst),
        "ram: pass phases (odd passes read randomly before the sequential verify)");
  Check(RamThreadCountFor(4) == 1 && RamThreadCountFor(8) == 2 && RamThreadCountFor(23) == 2 &&
            RamThreadCountFor(24) == 3 && RamThreadCountFor(32) == 4 && RamThreadCountFor(128) == 4,
        "ram: tester slots scale with the CPU (2 from 8, 3 from 24, 4 from 32 logical CPUs)");
  WorkAssignment big = PlanWork(32, RamThreadCountFor(32), 28, 4, true, true, 0, false);
  Check(big.ram == 4 && big.io && big.Active() == 32, "slots: 32 CPUs steady run 4 RAM testers",
        Describe(big));
}

void TestIoPattern(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  constexpr size_t kWords = 2 * IO_BLOCK_SIZE / 8;
  std::vector<uint64_t> buf(kWords);
  FillIoChunk(buf.data(), 40, 2, 0xABC);
  uint64_t h1 = 0, h2 = 0;
  PatternError first;
  Check(VerifyIoChunk(buf.data(), 40, 2, 0xABC, h1, first) == 0 && h1 != 0,
        "io: clean chunk verifies");
  buf[IO_BLOCK_SIZE / 8 + 3] ^= 0x10;
  size_t bad = VerifyIoChunk(buf.data(), 40, 2, 0xABC, h2, first);
  Check(bad == 1 && first.index == 41 * IO_BLOCK_SIZE + 3 * 8 &&
            (first.expected ^ first.actual) == 0x10,
        "io: corrupted word located by file offset");
  Check(VerifyIoChunk(buf.data(), 39, 2, 0xABC, h2, first) > 500,
        "io: misdirected read (wrong block) detected");
}

// Real file, real uncached (overlapped on Windows) reads: 1 MiB, ~32 reads.
void TestIoStreamer(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t ioErrorsBefore = GetVerifyStats().ioErrors;
  const std::wstring path = IoTempFilePath(L"selftest");
  IoStreamer io;
  io.Configure(path, 1u << 20, 0x5E1F7E57ull, 4);
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i)
    io.Service(true); // create phase: one 256 KiB chunk per call
  IoStreamStats st = io.Stats();
  Check(st.ready && !st.disabled && FileExists(path), "io stream: pattern file created");
  // block = true guarantees >= 1 verified read per call: no sleeps, no timing.
  for (int i = 0; i < 256 && io.Stats().reads < 32 && !io.Stats().disabled; ++i)
    io.Service(true);
  for (int i = 0; i < 4; ++i) io.Service(false); // non-blocking path with reads in flight
  st = io.Stats();
  Check(st.reads >= 32 && st.readFailures == 0 && GetVerifyStats().ioErrors == ioErrorsBefore,
        "io stream: queued uncached reads verified",
        "reads " + std::to_string(st.reads) + " failures " + std::to_string(st.readFailures));
  io.Shutdown(true); // cancels + drains in-flight reads before freeing buffers
  Check(!io.Configured() && !FileExists(path), "io stream: shutdown drains I/O and deletes file");
  io.Shutdown(true);
  Check(!io.Configured(), "io stream: shutdown idempotent");
}

// Regression (review of 7075df0): mismatches stayed pending until a pass
// finished, and stopping/releasing the tester reset them unreported. One real
// 16 MiB tester on this thread (two fill steps, one verify step), no timing.
void TestRamInterruptedPass(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t savedAssign = g_App.assignment.load();
  const uint64_t savedRamBytes = g_RunOpts.ramBytes;
  const JobContext savedCtx = CurrentJob();
  CurrentJob().preemptible = false; // stop checks see quit only
  WorkAssignment a; // worker 0 = RAM tester 0
  a.ram = 1;
  g_App.assignment = a.Pack();
  g_RunOpts.ramBytes = 16ull << 20;

  auto errorsNow = [] { return GetVerifyStats().ramErrors; };
  const uint64_t before = errorsNow(), globalBefore = g_App.errors.load();
  const bool filled = RunRamTesterSlice(0, 0, 1, 2); // fill both 8 MiB chunks
  const bool injected = RamTesterCorruptForTest(0, 12345, 1ull << 17);
  RunRamTesterSlice(0, 0, 1, 1); // verify chunk 0: finds the flipped word
  const uint64_t detected = errorsNow() - before;
  Check(filled && injected && detected == 1 && g_App.errors.load() - globalBefore == 1,
        "ram: mismatch reported when detected, not at the end of the pass",
        "injected " + std::to_string(injected) + " reported " + std::to_string(detected));
  ReleaseRamTesters(); // stop mid-pass (mode change / quit)
  Check(errorsNow() - before == 1, "ram: releasing an interrupted pass keeps its errors",
        std::to_string(errorsNow() - before));

  // A completed pass must not count an already reported error again.
  const uint64_t before2 = errorsNow();
  RunRamTesterSlice(0, 0, 1, 2);
  RamTesterCorruptForTest(0, 777, 1);
  RunRamTesterSlice(0, 0, 1, 1);
  RamTesterCorruptForTest(0, 777, 1); // repaired: the random phase reads it clean
  RunRamTesterSlice(0, 0, 1);         // rest of the pass
  Check(errorsNow() - before2 == 1 && GetAuxStatus().ramPasses >= 1,
        "ram: finishing the pass does not double-count reported errors",
        std::to_string(errorsNow() - before2));
  // A whole odd pass (descending streaming fill, random reads first, inversion,
  // complement, burst) on the real tester stays clean.
  const uint64_t passesBefore = GetAuxStatus().ramPasses, before3 = errorsNow();
  RunRamTesterSlice(0, 0, 1); // pass 1
  RunRamTesterSlice(0, 0, 1); // pass 2
  Check(errorsNow() == before3 && GetAuxStatus().ramPasses == passesBefore + 2,
        "ram: odd and even passes with all write phases complete without errors",
        std::to_string(GetAuxStatus().ramPasses - passesBefore) + " passes");
  ReleaseRamTesters();
  AuxStatusReset();

  g_App.assignment = savedAssign;
  g_RunOpts.ramBytes = savedRamBytes;
  CurrentJob() = savedCtx;
}
} // namespace

void RunAuxSelfTests(SelfCheckFn check) {
  TestSlotPlanner(check);
  TestRandomChains(check);
  TestTransientRead(check);
  TestRamWritePhases(check);
  TestRamInterruptedPass(check);
  TestIoPattern(check);
  TestIoStreamer(check);
}
