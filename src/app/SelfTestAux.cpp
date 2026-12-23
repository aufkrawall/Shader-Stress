// SelfTestAux.cpp - --self-test units for the worker-slot planner and the RAM
// tester (pattern helpers, interleaved random-read chains, cache eviction and
// interrupted passes). Single-threaded, a few MiB, well under a second.
#include "core/Topology.h"
#include "engine/AuxStress.h"
#include "engine/Scheduler.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <string>
#include <thread>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
std::string Describe(const WorkAssignment &a) {
  return "offset " + std::to_string(a.offset) + " comps " + std::to_string(a.comps) +
         " decomp " + std::to_string(a.decomp) + " io " + std::to_string(a.io) + " ram " +
         std::to_string(a.ram);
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

  // Spread RAM testers (dynamic mode): every slot keeps exactly one role, the
  // role counts stay those of the request and testers do not share a core
  // (slot order of an SMT CPU: one slot per core, then the siblings).
  bool spread = a.Pack() != 0;
  std::string badSpread;
  for (int slots : {1, 2, 3, 4, 8, 12, 16, 24, 32, 64, 256, 4096})
    for (int ram = 1; ram <= std::min(slots, 12); ++ram)
      for (int place : {1, 2, slots / 2 + 1, slots}) {
        if (place > WorkAssignment::RAM_PLACES) continue;
        WorkAssignment p;
        p.ram = ram;
        p.io = ram < slots ? 1 : 0;
        p.decomp = (slots - ram - p.io) / 3;
        p.comps = slots - ram - p.io - p.decomp;
        p.ramPlace = place;
        int count[5] = {};
        uint64_t testers = 0;
        bool shared = false;
        std::vector<int> cores;
        for (int i = 0; i < slots; ++i) {
          const WorkerRole r = RoleOf(i, p);
          ++count[(int)r];
          const int k = RamTesterIndexOf(i, p);
          spread &= (k >= 0) == (r == WorkerRole::Ram);
          if (k < 0) continue;
          testers |= 1ull << k;
          const int core = i % std::max(1, slots / 2);
          shared |= std::find(cores.begin(), cores.end(), core) != cores.end();
          cores.push_back(core);
        }
        const bool good = WorkAssignment::Unpack(p.Pack()) == p && count[(int)WorkerRole::Compute] == p.comps &&
                          count[(int)WorkerRole::Decompress] == p.decomp && count[(int)WorkerRole::Stream] == p.io &&
                          count[(int)WorkerRole::Ram] == ram && testers == (1ull << ram) - 1 &&
                          RoleOf(slots, p) == WorkerRole::Idle &&
                          !(shared && slots >= 8 && slots % 2 == 0 && ram == RamThreadCountFor(slots));
        if (!good) badSpread = Describe(p) + " place " + std::to_string(place);
        spread &= good;
      }
  Check(spread, "slots: spread RAM testers leave every slot one role, on different cores", badSpread);
  // Regression: testers always sat on the last slots (E-cores, the second CCD).
  bool everySlot = true, everyTester = true;
  for (int slots : {8, 16, 24, 32}) {
    WorkAssignment p;
    p.ram = RamThreadCountFor(slots);
    p.comps = slots - p.ram;
    const int pool = std::max(p.ram, slots / 2);
    std::vector<int> hit((size_t)slots, 0), used((size_t)pool, 0);
    for (p.ramPlace = 1; p.ramPlace <= slots; ++p.ramPlace)
      for (int i = 0; i < slots; ++i)
        if (const int t = RamPoolIndexOf(i, p, pool); t >= 0) ++hit[(size_t)i], ++used[(size_t)t];
    for (int h : hit) everySlot &= h == p.ram;
    for (int u : used) everyTester &= u > 0;
  }
  Check(everySlot && everyTester, "slots: the RAM testers move over every core and use all their memory");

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
                 (need > slots || ((p.io != 0) == io && p.ram == (ram ? ramWanted : 0) &&
                                   p.comps == c && p.decomp == d));
            if (!ok)
              bad = "slots " + std::to_string(slots) + " req " + std::to_string(c) + "/" +
                    std::to_string(d) + " f" + std::to_string(f) + " -> " + Describe(p);
          }
  }
  Check(ok, "slots: planner sweep (no oversubscription, aux only dropped when short)", bad);

  struct CheckMode {
    RunMode mode;
    WorkerRole role;
  };
  for (const CheckMode mode : {CheckMode{MODE_DECOMPRESS, WorkerRole::Decompress},
                               CheckMode{MODE_COMPILE, WorkerRole::Compute},
                               CheckMode{MODE_STORAGE, WorkerRole::Stream},
                               CheckMode{MODE_RAM, WorkerRole::Ram}}) {
    bool exact = true;
    for (int count : {1, 2, 16, 257, 4096}) {
      WorkAssignment isolated = PlanIsolatedWork(mode.mode, count);
      isolated.paused = true;
      const WorkAssignment decoded = WorkAssignment::Unpack(isolated.Pack());
      exact &= decoded.paused && decoded.Active() == count && RoleOf(count, decoded) == WorkerRole::Idle;
      for (int idx = 0; idx < count; ++idx)
        exact &= RoleOf(idx, decoded) == mode.role &&
                 RamTesterIndexOf(idx, decoded) == (mode.role == WorkerRole::Ram ? idx : -1);
    }
    Check(exact, "slots: isolated workload uses exactly the requested workers", ToNarrow(GetModeName(mode.mode)));
  }
  const WorkAssignment pinned = PlanIsolatedWork(MODE_DECOMPRESS, 16, 7);
  Check(pinned.Active() == 1 && RoleOf(6, pinned) == WorkerRole::Idle &&
            RoleOf(7, pinned) == WorkerRole::Decompress && RoleOf(8, pinned) == WorkerRole::Idle,
        "slots: explicit decode core still selects exactly one worker", Describe(pinned));
  Check(ModeUsesRam(MODE_DYNAMIC, false) && ModeUsesRam(MODE_STEADY, false) && ModeUsesRam(MODE_RAM, false) &&
            ModeUsesRam(MODE_RAM, true) && !ModeUsesRam(MODE_DYNAMIC, true) && !ModeUsesRam(MODE_STEADY, true) &&
            !ModeUsesRam(MODE_BENCHMARK, false) && !ModeUsesRam(MODE_CORE_CYCLE, false) &&
            !ModeUsesRam(MODE_DECOMPRESS, false) && !ModeUsesRam(MODE_COMPILE, false) &&
            !ModeUsesRam(MODE_STORAGE, false),
        "slots: only modes that schedule RAM testers configure a RAM pool");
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
  // Regression: random reads reported every mismatch as stored, without the
  // re-read of the other phases. `clean` is the memory, `buf` the first read.
  std::vector<uint64_t> clean(buf.size());
  FillPattern(clean.data(), clean.size(), 0, 9, 0);
  n = 0;
  hits = RandomVerify(buf.data(), buf.size(), 0, 9, 0, 65536, 77, rec, 2, &n, clean.data());
  Check(hits > 0 && n > 0 && rec[0].transient && rec[0].index == 3001 &&
            rec[0].transientMask == (1ull << 40) && rec[0].actual == buf[3001],
        "ram: random reads tell a one-time read error from a stored fault", std::to_string(hits));
  n = 0;
  RandomVerify(buf.data(), buf.size(), 0, 9, 0, 65536, 77, rec, 2, &n);
  Check(n > 0 && !rec[0].transient, "ram: random reads report a stored fault as stored");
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
  Check(bad == 1 && n == 1 && rec[0].transient && rec[0].index == base + 1234 &&
            rec[0].actual == scan[1234] && rec[0].transientMask == ((1ull << 5) | (1ull << 63)),
        "ram: one-read fault retains the exact word, first value and flipped bits",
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
            rec[1].index == base + 3000 && rec[1].actual == scan[3000] &&
            rec[1].transientMask == (1ull << 10),
        "ram: stored fault located, extra first-read bits reported as transient",
        std::to_string(bad) + " error(s)");
  scan = clean;
  scan[2999] ^= 1ull << 9;
  n = 0;
  bad = VerifyPattern(scan.data(), scan.size(), base, seed, ~0ull, rec, 4, &n, stored.data());
  Check(bad == 2 && n == 2 && rec[0].transient && rec[0].index == base + 2999 &&
            rec[0].transientMask == (1ull << 9) && !rec[1].transient && rec[1].index == base + 3000,
        "ram: the same bit at a different word on retry preserves both observations");
  n = 0;
  Check(VerifyPattern(clean.data(), clean.size(), base, seed, ~0ull, rec, 4, &n) == 0 && n == 0,
        "ram: clean blocks verify without a re-read error");
  // Unaligned start, partial last block: faults in the first and last word
  // (the cache eviction before the re-read must cover both ends).
  std::vector<uint64_t> part(2 * RAM_VERIFY_BLOCK_WORDS);
  uint64_t *const odd = part.data() + 3;
  const size_t oddLen = RAM_VERIFY_BLOCK_WORDS + 5;
  FillPattern(odd, oddLen, base, seed, 0);
  odd[0] ^= 1;
  odd[oddLen - 1] ^= 1ull << 63;
  n = 0;
  bad = VerifyPattern(odd, oddLen, base, seed, 0, rec, 4, &n);
  Check(bad == 2 && n == 2 && !rec[0].transient && rec[0].index == base && !rec[1].transient &&
            rec[1].index == base + oddLen - 1,
        "ram: stored faults at both ends of an unaligned partial block located",
        std::to_string(bad) + " error(s)");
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
  buf[777 * RAM_LINE_WORDS + 3] ^= 1ull << 33; // stored: wrong again on the re-read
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

  // A walk shorter than the prefetch distance and one line of eight faults.
  FillPattern(buf.data(), 3 * RAM_LINE_WORDS, base, seed, 0);
  for (size_t j = 0; j < RAM_LINE_WORDS; ++j) buf[RAM_LINE_WORDS + j] ^= 1ull << j;
  PatternError line[RAM_LINE_WORDS];
  size_t lineCount = 0;
  pos = 0;
  bad = InvertLinesRandomOrder(buf.data(), 3, base, seed, 0, RamCoprimeStep(3), &pos, 3, line,
                               RAM_LINE_WORDS, &lineCount);
  bool everyWord = bad == RAM_LINE_WORDS && lineCount == RAM_LINE_WORDS;
  for (size_t j = 0; everyWord && j < RAM_LINE_WORDS; ++j)
    everyWord = line[j].index == base + RAM_LINE_WORDS + j && !line[j].transient &&
                (line[j].expected ^ line[j].actual) == (1ull << j);
  m = 0;
  Check(everyWord && VerifyPattern(buf.data(), 3 * RAM_LINE_WORDS, base, seed, ~(uint64_t)0, nullptr, 0, &m) == 0,
        "ram: inversion classifies every word of a bad line before overwriting it",
        std::to_string(bad) + " error(s)");
  Check(RamEarlyVerifyGapBytes(0) == 32ull << 20 && RamEarlyVerifyGapBytes(16ull << 20) == 32ull << 20 &&
            RamEarlyVerifyGapBytes(96ull << 20) == 96ull << 20 &&
            RamEarlyVerifyGapBytes((96ull << 20) + 1) == 97ull << 20 &&
            RamEarlyVerifyGapBytes(~0ull) == 1024ull << 20,
        "ram: early verify stays at least the largest L3 behind the fill");
  Check(ParseCacheSizeBytes("32768K\n") == (32ull << 20) && ParseCacheSizeBytes("96M") == (96ull << 20) &&
            ParseCacheSizeBytes("1G") == (1ull << 30) && ParseCacheSizeBytes("4096") == 4096 &&
            ParseCacheSizeBytes("") == 0 && ParseCacheSizeBytes("0K") == 0 &&
            ParseCacheSizeBytes("32X") == 0 && ParseCacheSizeBytes("99999999999999999999K") == 0,
        "topology: sysfs cache size parser handles K/M/G suffixes and rejects malformed input");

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
  constexpr uint64_t GiB = 1ull << 30;
  Check(RamPoolTestersFor(8, 2, 16 * GiB) == 8 && RamPoolTestersFor(16, 4, 16 * GiB) == 16 &&
            RamPoolTestersFor(8, 2, 256ull << 20) == 4 && RamPoolTestersFor(8, 2, 64ull << 20) == 2 &&
            RamPoolTestersFor(1, 1, 0) == 1 && RamPoolTestersFor(5000, 4, 900 * GiB) == RAM_MAX_TESTERS,
        "ram: one tester per fast core, fewer when the test size is small");
  const WorkAssignment ramPhase = PlanWork(16, 8, 0, 0, false, true, 0, false);
  Check(ramPhase.ram == 8 && ramPhase.Active() == 8 && RoleOf(7, ramPhase) == WorkerRole::Ram &&
            RoleOf(8, ramPhase) == WorkerRole::Idle,
        "slots: the RAM phase runs one tester on every core", Describe(ramPhase));
  WorkAssignment big = PlanWork(32, RamThreadCountFor(32), 28, 4, true, true, 0, false);
  Check(big.ram == 4 && big.io && big.Active() == 32, "slots: 32 CPUs steady run 4 RAM testers",
        Describe(big));
  // Regression: steady mode kept all testers on the last slots. Slot order of
  // 2 CCDs x 8 cores with SMT: cores 0-15, then their siblings; of 8 P-cores
  // with SMT + 16 E-cores: 8 primaries, 8 siblings, 16 E-cores.
  int firstCcd = 0, firstCcdBefore = 0, pCores = 0, pCoresBefore = 0;
  for (int slot = 0; slot < 32; ++slot) {
    big.ramPlace = 0;
    const bool before = RoleOf(slot, big) == WorkerRole::Ram;
    big.ramPlace = STEADY_RAM_PLACE;
    const bool now = RoleOf(slot, big) == WorkerRole::Ram;
    firstCcd += now && slot % 16 < 8;
    firstCcdBefore += before && slot % 16 < 8;
    pCores += now && slot < 16;
    pCoresBefore += before && slot < 16;
  }
  Check(firstCcd == 2 && pCores == 2 && firstCcdBefore == 0 && pCoresBefore == 0,
        "slots: steady RAM testers are split between both CCDs, and between P- and E-cores",
        std::to_string(firstCcd) + " on the first CCD, " + std::to_string(pCores) + " on P-cores");
}

// Regression (review of d33cce2): mismatches stayed pending until a pass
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
  // Every phase counts what it checked: with streaming stores a pass reads the
  // memory back 4 times in order (verify, invert, complement, burst) plus the
  // random reads, which used to be missing.
  const uint64_t words = (16ull << 20) / 8, verifiedBefore = GetVerifyStats().ramBytesVerified;
  RunRamTesterSlice(0, 0, 1);
  const uint64_t verified = GetVerifyStats().ramBytesVerified - verifiedBefore;
  const uint64_t expected = ((RamHasStreamingStores() ? 4 : 3) * words + RamRandomStepsFor(words)) * 8;
  Check(verified == expected, "ram: verified bytes include the random reads",
        std::to_string(verified) + " of " + std::to_string(expected));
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

  // Regression: --mode ram with a small --ram-mb gave every worker less than a
  // tester accepts; all of them gave up and the run tested nothing.
  auto testersFor = [](uint64_t mib, int wanted) {
    ConfigureRamPool(mib << 20, wanted);
    return RamPoolTesters();
  };
  Check(testersFor(128, 16) == 8 && testersFor(16, 4) == 1 && testersFor(33, 2) == 2 && testersFor(8, 2) == 1 &&
            testersFor(4096, 16) == 16 && testersFor(0, 3) == 3,
        "ram: no more testers than the test size has room for");

  // Regression: every tester measured free memory itself, so later ones got
  // less (4 testers: 54% instead of 70%). The size is fixed before the first
  // allocation; changing the limit in between stands for shrinking memory.
  g_RunOpts.ramBytes = 64ull << 20;
  ConfigureRamPool(ComputeRamTestBytes(), 2);
  WorkAssignment two;
  two.ram = 2;
  g_App.assignment = two.Pack();
  const bool first = RunRamTesterSlice(0, 0, 2, 1);
  g_RunOpts.ramBytes = 32ull << 20;
  const bool second = RunRamTesterSlice(1, 1, 2, 1);
  const uint64_t held = GetAuxStatus().ramBytes;
  Check(first && second && held == 64ull << 20, "ram: all testers get the same share of the memory",
        std::to_string(held >> 20) + " MiB held");
  ReleaseRamTesters();
  AuxStatusReset();
  ConfigureRamPool(0, 1);
  g_App.assignment = a.Pack();

  // Enough 8 MiB chunks to exceed the verification gap of this CPU's L3 with
  // one chunk left: the next step must check chunk zero while that last chunk
  // is still unwritten.
  const uint64_t gapChunks = (RamEarlyVerifyGapBytes(LargestL3Bytes()) + (8ull << 20) - 1) >> 23;
  g_RunOpts.ramBytes = (gapChunks + 2) << 23;
  const uint64_t beforeEarly = errorsNow();
  const bool started = RunRamTesterSlice(0, 0, 1, gapChunks + 1);
  const bool injectedEarly = RamTesterCorruptForTest(0, 777, 1);
  RunRamTesterSlice(0, 0, 1, 1);
  Check(started && injectedEarly && errorsNow() == beforeEarly + 1 && GetAuxStatus().ramPasses == 0,
        "ram: verifies the first chunk before the initial fill finishes");
  ReleaseRamTesters();
  AuxStatusReset();

  g_App.assignment = savedAssign;
  g_RunOpts.ramBytes = savedRamBytes;
  CurrentJob() = savedCtx;
}

// Regression: a RAM worker kept its tester when the next load gave it another
// one, because only the role was compared; the new owner of that tester waited
// for the rest of the pass. The new assignment is published while the slice is
// parked at its first stop check: no timing involved.
void TestRamHandover(SelfCheckFn check) {
  const uint64_t savedAssign = g_App.assignment.load(), savedRamBytes = g_RunOpts.ramBytes;
  const int savedComps = g_App.activeCompilers.load(), savedDecomp = g_App.activeDecomp.load();
  const bool savedRam = g_App.ramActive.load(), savedIo = g_App.ioActive.load();
  g_RunOpts.ramBytes = 32ull << 20;
  ConfigureRamPool(32ull << 20, 2);
  WorkAssignment a;
  a.ram = 2;
  a.paused = true;
  g_App.assignment = a.Pack();
  const uint64_t passes = GetAuxStatus().ramPasses, verified = GetVerifyStats().ramBytesVerified;
  const uint64_t parks = PatternParkCount();
  bool ran = false;
  std::thread worker([&] {
    JobContext &ctx = CurrentJob();
    ctx.worker = 0;
    ctx.preemptible = true;
    AdmitWork(WorkerRole::Ram, g_App.workGen.load() - 1);
    ran = RunRamTesterSlice(0, 0, 2);
  });
  while (PatternParkCount() == parks) std::this_thread::yield();
  a.ramPlace = 2; // worker 0 keeps the RAM role, but with tester 1
  const bool moved = RoleOf(0, a) == WorkerRole::Ram && RamPoolIndexOf(0, a, 2) == 1 && RamPoolIndexOf(1, a, 2) == 0;
  g_App.assignment = a.Pack();
  PauseWork(false);
  worker.join();
  check(ran && moved && GetAuxStatus().ramPasses == passes && GetVerifyStats().ramBytesVerified == verified,
        "ram: a worker that gets another tester hands over its old one at once",
        std::to_string(GetAuxStatus().ramPasses - passes) + " passes finished on the old tester, moved " +
            std::to_string(moved));
  ReleaseRamTesters();
  AuxStatusReset();
  ConfigureRamPool(0, 1);
  g_App.assignment = savedAssign;
  g_App.activeCompilers = savedComps;
  g_App.activeDecomp = savedDecomp;
  g_App.ramActive = savedRam;
  g_App.ioActive = savedIo;
  g_RunOpts.ramBytes = savedRamBytes;
}
} // namespace

void RunAuxSelfTests(SelfCheckFn check) {
  TestSlotPlanner(check);
  TestRandomChains(check);
  TestTransientRead(check);
  TestRamWritePhases(check);
  TestRamInterruptedPass(check);
  TestRamHandover(check);
}
