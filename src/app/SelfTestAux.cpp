// SelfTestAux.cpp - --self-test units for the worker-slot planner and the RAM /
// I/O testers (pattern helpers, interleaved random-read chains, a tiny I/O
// streamer round trip). Single-threaded, a few MiB, well under a second.
#include "core/Topology.h"
#include "engine/AuxStress.h"
#include "engine/IoAssets.h"
#include "engine/IoBackend.h"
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

void TestIoPattern(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  constexpr size_t kWords = 2 * IO_BLOCK_SIZE / 8;
  std::vector<uint64_t> buf(kWords);
  FillIoChunk(buf.data(), 40, 2, 0xABC);
  PatternError first;
  Check(VerifyIoChunk(buf.data(), 40, 2, 0xABC, first) == 0,
        "io: clean chunk verifies");
  buf[IO_BLOCK_SIZE / 8 + 3] ^= 0x10;
  size_t bad = VerifyIoChunk(buf.data(), 40, 2, 0xABC, first);
  Check(bad == 1 && first.index == 41 * IO_BLOCK_SIZE + 3 * 8 &&
            (first.expected ^ first.actual) == 0x10,
        "io: corrupted word located by file offset");
  Check(VerifyIoChunk(buf.data(), 39, 2, 0xABC, first) > 500,
        "io: misdirected read (wrong block) detected");
  // Generation tags: a rewritten chunk differs from its previous version in
  // every word, generation 0 is the created file's pattern.
  FillIoChunk(buf.data(), 40, 2, IoGenerationSeed(0xABC, 3));
  Check(IoGenerationSeed(0xABC, 0) == 0xABC &&
            VerifyIoChunk(buf.data(), 40, 2, IoGenerationSeed(0xABC, 2), first) == kWords &&
            VerifyIoChunk(buf.data(), 40, 2, IoGenerationSeed(0xABC, 3), first) == 0,
        "io: generation tag changes every word (stale data detected)");

  // Read size mix: 4 KiB - 1 MiB, multiples of 4 KiB, 64 KiB most common.
  uint64_t counts[21] = {}, x = 5;
  bool shapes = true;
  for (int i = 0; i < 20000; ++i) {
    const uint32_t len = IoReadSizeFor(x = Mix64(x));
    shapes &= len >= 4096 && len <= IO_MAX_REQUEST && len % 4096 == 0 && (len & (len - 1)) == 0;
    int k = 0;
    while ((4096u << k) < len) ++k;
    counts[k]++;
  }
  int most = 0, kinds = 0;
  for (int k = 0; k < 21; ++k) {
    kinds += counts[k] > 0;
    if (counts[k] > counts[most]) most = k;
  }
  Check(shapes && kinds == 7 && (4096u << most) == 65536u, "io: read sizes 4 KiB-1 MiB, 64 KiB most common",
        "kinds " + std::to_string(kinds) + " most " + std::to_string(4096u << most));
}

// Real file, real uncached (overlapped on Windows) reads: 1 MiB, ~32 reads.
void TestIoStreamer(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t ioErrorsBefore = GetVerifyStats().ioErrors;
  const std::wstring path = IoTempFilePath(L"selftest");
  IoStreamer io;
  io.Configure(path, 1u << 20, 0x5E1F7E57ull, 4, 0); // read-only
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i)
    io.Service(true); // create phase: one 256 KiB chunk per call
  IoStreamStats st = io.Stats();
  Check(st.ready && !st.disabled && FileExists(path), "io stream: pattern file created");
  // block = true guarantees >= 1 verified read per call: no sleeps, no timing.
  for (int i = 0; i < 256 && !io.Stats().disabled &&
                  (io.Stats().reads < 32 || io.Stats().firstSweepVerified < (1u << 20)); ++i)
    io.Service(true);
  for (int i = 0; i < 4; ++i) io.Service(false); // non-blocking path with reads in flight
  st = io.Stats();
  Check(st.reads >= 32 && st.readFailures == 0 && GetVerifyStats().ioErrors == ioErrorsBefore,
        "io stream: queued uncached reads verified",
        "reads " + std::to_string(st.reads) + " failures " + std::to_string(st.readFailures));
  Check(st.firstSweepVerified == (1u << 20) && st.sweeps >= 1,
        "io stream: deterministic sweep checks every byte of the file");
  io.Shutdown(true); // cancels + drains in-flight reads before freeing buffers
  Check(!io.Configured() && !FileExists(path), "io stream: shutdown drains I/O and deletes file");
  io.Shutdown(true);
  Check(!io.Configured(), "io stream: shutdown idempotent");
  Check(st.writes == 0 && st.sectorSize >= 4096 && st.queueDepth >= 1,
        "io stream: read-only mode never rewrites; sector size queried",
        "writes " + std::to_string(st.writes) + " sector " + std::to_string(st.sectorSize));
}

// Rewrites with generation tags and mismatch classification on a real 1 MiB
// file: unlimited write budget, injected faults (corrupted transfer, lost
// write, wrong write). Bounded loops of blocking steps, no timing.
void TestIoStreamerWrites(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t ioErrorsBefore = GetVerifyStats().ioErrors;
  const std::wstring path = IoTempFilePath(L"selftestw");
  IoStreamer io;
  io.Configure(path, 1u << 20, 0x5E1F7E58ull, 4, IO_WRITE_UNLIMITED);
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i) io.Service(true);
  for (int i = 0; i < 4000 && (io.Stats().writes < 16 || io.Stats().reads < 64) && !io.Stats().disabled; ++i)
    io.Service(true);
  IoStreamStats st = io.Stats();
  auto describe = [&](const IoStreamStats &v) {
    return "reads " + std::to_string(v.reads) + " writes " + std::to_string(v.writes) + " transient " +
           std::to_string(v.transientMismatches) + " stale " + std::to_string(v.staleMismatches) +
           " persistent " + std::to_string(v.persistentMismatches) + " quarantined " +
           std::to_string(v.quarantinedChunks);
  };
  Check(st.writes >= 16 && st.reads >= 64 && st.writeFailures == 0 && st.readFailures == 0 &&
            st.transientMismatches + st.staleMismatches + st.persistentMismatches == 0 &&
            GetVerifyStats().ioErrors == ioErrorsBefore,
        "io stream: generation rewrites interleaved with verified reads", describe(st));
  Check(st.writeReadbacks + 1 >= st.writes && st.writeReadbacks <= st.writes &&
            st.writeBytesIssued >= st.writeBytes,
        "io stream: each completed rewrite queues a verification read before the next write");

  io.InjectForTest(IoTestFault::CorruptNextRead);
  for (int i = 0; i < 64 && io.Stats().transientMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.transientMismatches == 1 && st.staleMismatches == 0 && st.persistentMismatches == 0 &&
            st.quarantinedChunks == 0,
        "io stream: corrupted transfer, clean re-read -> transient", describe(st));

  io.InjectForTest(IoTestFault::LoseNextWrite);
  for (int i = 0; i < 4000 && io.Stats().staleMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.staleMismatches == 1 && st.persistentMismatches == 0 && st.quarantinedChunks == 1,
        "io stream: lost write -> stale previous generation, chunk excluded", describe(st));

  io.ResumeWritesForTest();
  io.InjectForTest(IoTestFault::CorruptNextWrite);
  for (int i = 0; i < 4000 && io.Stats().persistentMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.persistentMismatches == 1 && st.staleMismatches == 1,
        "io stream: wrong data written -> persistent", describe(st));
  io.InjectForTest(IoTestFault::DifferentRetry);
  for (int i = 0; i < 64 && io.Stats().changedMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.changedMismatches == 1 && st.persistentMismatches == 1 && st.quarantinedChunks == 3,
        "io stream: different corruption on retry is distinct from identical bad bytes", describe(st));
  Check(GetVerifyStats().ioErrors > ioErrorsBefore + 2, "io stream: classified mismatches count as I/O errors",
        std::to_string(GetVerifyStats().ioErrors - ioErrorsBefore));
  io.Shutdown(true);
  Check(!FileExists(path), "io stream (writes): shutdown deletes the file");

  // --io-path / GUI folder: the file goes to the chosen directory.
  const std::wstring before = IoDirectory();
  const std::wstring tmp = IoTempFilePath(L"probe");
  const std::wstring tmpDir = tmp.substr(0, tmp.find_last_of(L"\\/"));
  SetIoDirectory(tmpDir);
  const std::wstring inDir = IoTempFilePath(L"x");
  SetIoDirectory(before);
  Check(IsUsableIoDirectory(tmpDir) && !IsUsableIoDirectory(tmpDir + L"/no-such-dir-5e1f") &&
            inDir.rfind(tmpDir, 0) == 0,
        "io path: chosen directory used, missing directory rejected");
}

// Compressed blocks of the storage-only test: layout, checks and fault
// attribution on a 4 MiB area in memory.
void TestIoAssets(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  constexpr uint64_t kArea = 4ull << 20;
  auto build = [&](IoAssets &a, std::vector<uint8_t> &bytes) {
    a.Begin(kArea, 77);
    bytes.resize((size_t)kArea);
    bool ok = true;
    for (size_t at = 0; at < kArea; at += IO_CHUNK_SIZE) ok &= a.Produce(bytes.data() + at, IO_CHUNK_SIZE);
    return ok;
  };
  IoAssets a, twin;
  std::vector<uint8_t> area, same;
  bool layout = build(a, area) && build(twin, same) && area == same && a.Blocks().size() > 12;
  uint64_t end = 0;
  uint32_t profiles = 0;
  size_t stored = 0;
  bool clean = true;
  for (size_t i = 0; i < a.Blocks().size(); ++i) {
    const IoAssetBlock &b = a.Blocks()[i];
    layout &= b.offset == end && b.offset % IO_BLOCK_SIZE == 0 && b.bytes % IO_BLOCK_SIZE == 0 &&
              b.packed <= b.bytes && b.packed + IO_BLOCK_SIZE > b.bytes;
    end = b.offset + b.bytes;
    stored += b.bytes;
    profiles |= 1u << (int)DecompProfileFor(b.seed, 0);
    clean &= a.Check(i, area.data() + b.offset) == IoAssetResult::Ok;
  }
  Check(layout && end <= kArea && profiles == 0xF && stored < a.Blocks().size() * kDecompChunkBytes,
        "io assets: blocks are packed back to back, reproducible and hold all data profiles",
        std::to_string(a.Blocks().size()) + " blocks, profiles " + std::to_string(profiles));
  Check(clean, "io assets: every block unpacks to its original data");

  const IoAssetBlock b = a.Blocks()[3];
  uint8_t *data = area.data() + b.offset;
  const size_t word = b.packed / 16;
  data[word * 8 + 1] ^= 0x04;
  PatternError first;
  const bool wrong = a.Check(3, data) == IoAssetResult::StoredWrong;
  const size_t bad = a.Compare(3, data, first);
  data[word * 8 + 1] ^= 0x04;
  Check(wrong && bad == 1 && first.index == b.offset + word * 8 && (first.expected ^ first.actual) == 0x400 &&
            a.Compare(3, data, first) == 0,
        "io assets: a flipped stored bit is a storage error, located by regenerating the block",
        std::to_string(bad) + " bad word(s)");
  a.InjectForTest(IoAssetFault::DecodeOnce);
  const IoAssetResult once = a.Check(3, data);
  a.InjectForTest(IoAssetFault::DecodeTwice);
  const IoAssetResult twice = a.Check(3, data);
  a.InjectForTest(IoAssetFault::BufferFlip);
  const IoAssetResult flipped = a.Check(3, data);
  data[b.packed / 2] ^= 0x20;
  Check(once == IoAssetResult::DecodeTransient && twice == IoAssetResult::DecodePersistent &&
            flipped == IoAssetResult::BufferChanged && a.Check(3, data) == IoAssetResult::Ok,
        "io assets: intact data unpacked wrong is a CPU fault, changed in between a memory fault");
  Check(IoAssetBytesFor(32ull << 20) == 24ull << 20 && IoAssetBytesFor(512ull << 20) == 64ull << 20 &&
            IoAssetBytesFor(1ull << 20) == 0 && IoAssetBytesFor(IO_CHUNK_SIZE) == 0 &&
            IoAssetBytesFor((7ull << 20) + IO_CHUNK_SIZE) % IO_CHUNK_SIZE == 0,
        "io assets: share of the file (three quarters, at most 64 MiB, none in tiny files)");
}

// The same through a real 4 MiB file: 1 MiB of patterns, 3 MiB of blocks.
void TestIoAssetStreaming(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const std::wstring path = IoTempFilePath(L"selftesta");
  const JobContext savedCtx = CurrentJob();
  CurrentJob().lp = GetTopology().cpus[0].lp; // injected CPU errors name a CPU
  IoStreamer io;
  io.Configure(path, 1u << 20, 0xA55E7ull, 2, IO_WRITE_UNLIMITED, 3u << 20);
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i) io.Service(true);
  const VerifyStats before = GetVerifyStats();
  auto run = [&](auto done) {
    for (int i = 0; i < 4000 && !io.Stats().disabled && !done(io.Stats()); ++i) io.Service(true);
    return io.Stats();
  };
  IoStreamStats st = run([](const IoStreamStats &s) {
    return s.assetsUnpacked >= 2 * s.assetCount && s.writes >= 4 && s.firstSweepVerified == (1u << 20);
  });
  VerifyStats now = GetVerifyStats();
  Check(st.assetCount > 8 && st.assetsUnpacked >= 2 * st.assetCount && st.writes >= 4 &&
            st.firstSweepVerified == (1u << 20) && now.ioErrors == before.ioErrors &&
            now.cpuErrors == before.cpuErrors && now.decompPasses - before.decompPasses >= st.assetsUnpacked,
        "io assets: blocks are read, checked and unpacked next to sweeps and rewrites of the pattern area",
        std::to_string(st.assetsUnpacked) + " of " + std::to_string(st.assetCount) + " blocks, writes " +
            std::to_string(st.writes));

  // A damaged transfer may hit either kind of read: repeat until a block was hit.
  for (int i = 0; i < 200 && io.Stats().assetMismatches == 0; ++i) {
    const uint64_t seen = io.Stats().transientMismatches;
    io.InjectForTest(IoTestFault::CorruptNextRead);
    run([&](const IoStreamStats &s) { return s.transientMismatches > seen; });
  }
  st = io.Stats();
  Check(st.assetMismatches == 1 && st.assetUnpackErrors == 0 && st.quarantinedChunks == 0 &&
            GetVerifyStats().cpuErrors == before.cpuErrors,
        "io assets: a damaged transfer is a transient storage error, not a CPU error");
  for (int i = 0; i < 200 && io.Stats().assetMismatches == 1; ++i) {
    const uint64_t seen = io.Stats().changedMismatches;
    io.InjectForTest(IoTestFault::DifferentRetry);
    run([&](const IoStreamStats &s) { return s.changedMismatches > seen; });
  }
  Check(io.Stats().assetMismatches == 2 && io.Stats().quarantinedChunks >= 1,
        "io assets: a block that is wrong on both reads is excluded");

  now = GetVerifyStats();
  for (IoTestFault f : {IoTestFault::UnpackOnce, IoTestFault::UnpackTwice, IoTestFault::UnpackBuffer}) {
    const uint64_t seen = io.Stats().assetUnpackErrors;
    io.InjectForTest(f);
    run([&](const IoStreamStats &s) { return s.assetUnpackErrors > seen; });
  }
  st = io.Stats();
  const VerifyStats after = GetVerifyStats();
  Check(st.assetUnpackErrors == 3 && after.cpuErrors == now.cpuErrors + 2 &&
            after.ramErrors == now.ramErrors + 1 && after.ioErrors == now.ioErrors,
        "io assets: faults after an intact transfer count as CPU or RAM errors, not storage errors",
        std::to_string(st.assetUnpackErrors) + " unpack errors");
  io.Shutdown(true);
  Check(!FileExists(path), "io assets: shutdown deletes the file");
  CurrentJob() = savedCtx;
}

// Regression: ReadStep refilled each slot inside the completion loop after
// marking the whole batch idle, so an early refill could start a write to a
// chunk whose earlier read in the same batch still needed an uncached retry.
void TestIoBatchRefill(SelfCheckFn check) {
  struct MemBackend : IoBackend {
    std::vector<uint8_t> disk;
    std::vector<IoCompletion> ready;
    bool corruptSweep = true;
    bool CreatePatternFile(const std::wstring &) override { disk.clear(); return true; }
    bool AppendChunk(const void *p, size_t len) override {
      const auto *b = static_cast<const uint8_t *>(p);
      disk.insert(disk.end(), b, b + len);
      return true;
    }
    bool FinishCreate() override { return true; }
    bool OpenUncached(const std::wstring &, int, bool, std::wstring &m) override { m = L"mem"; return true; }
    bool Asynchronous() const override { return true; }
    void Submit(int slot, void *buf, uint64_t off, uint32_t len, bool write) override {
      if (write) std::memcpy(disk.data() + off, buf, len);
      else {
        std::memcpy(buf, disk.data() + off, len);
        if (corruptSweep && slot == 0 && len == disk.size()) {
          for (size_t at = 0; at < len; at += IO_GEN_CHUNK) static_cast<uint8_t *>(buf)[at] ^= 1;
          corruptSweep = false;
        }
      }
      ready.push_back(IoCompletion{slot, true, 0, len});
    }
    int Reap(IoCompletion *out, int max, bool) override {
      // Deliver slot 1 (clean read) before slot 0 (corrupted full-file sweep).
      std::sort(ready.begin(), ready.end(), [](const auto &a, const auto &b) { return a.slot > b.slot; });
      const int n = std::min<int>(max, (int)ready.size());
      for (int i = 0; i < n; ++i) out[i] = ready[(size_t)i];
      ready.erase(ready.begin(), ready.begin() + n);
      return n;
    }
    int InFlight() const override { return (int)ready.size(); }
    bool ReadSync(void *buf, uint64_t off, uint32_t len) override {
      std::memcpy(buf, disk.data() + off, len);
      return true;
    }
    void CancelAll() override { ready.clear(); }
    void Close() override { ready.clear(); }
    uint32_t SectorSize() const override { return 4096; }
    std::wstring Describe(const std::wstring &) const override { return L"mem"; }
    void Delete(const std::wstring &) override {}
  };
  IoStreamer io;
  io.ConfigureForTest(std::make_unique<MemBackend>(), L"mem", IO_CHUNK_SIZE, 0xB47C4ull, 2,
                      IO_WRITE_UNLIMITED, 0);
  io.Service(true); // create 256 KiB (4 chunks) and issue slots 0 (sweep) + 1 (read)
  io.Service(true); // reap both together: slot 1 refills before slot 0 verifies
  const IoStreamStats st = io.Stats();
  io.Shutdown(true);
  check(st.transientMismatches == 4 && st.changedMismatches == 0 && st.persistentMismatches == 0 &&
            st.quarantinedChunks == 0,
        "io: mid-batch refill never starts a write before the batch's reads are verified",
        "transient " + std::to_string(st.transientMismatches) + ", changed " +
            std::to_string(st.changedMismatches) + ", quarantined " + std::to_string(st.quarantinedChunks));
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
} // namespace

void RunAuxSelfTests(SelfCheckFn check) {
  TestSlotPlanner(check);
  TestRandomChains(check);
  TestTransientRead(check);
  TestRamWritePhases(check);
  TestRamInterruptedPass(check);
  TestIoPattern(check);
  TestIoStreamer(check);
  TestIoStreamerWrites(check);
  TestIoAssets(check);
  TestIoAssetStreaming(check);
  TestIoBatchRefill(check);
}
