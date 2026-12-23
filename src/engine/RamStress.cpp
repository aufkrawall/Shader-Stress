// RamStress.cpp - Verified RAM/IMC tester: resumable passes of pattern fill,
// sequential verify, interleaved dependent random reads, a random-order
// inversion with complement verify and a write-then-immediate-read burst
// (pattern kernels: RamPatterns.cpp). Every word written is read back and
// checked. Runs in slices on the pinned worker that holds a WorkerRole::Ram slot.
#include "core/Topology.h"
#include "engine/AuxStress.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <cerrno>

#ifdef PLATFORM_MACOS
#include <mach/mach.h>
#endif

namespace {
std::mutex s_statusMtx;
AuxStatus s_status;

uint64_t AvailablePhysicalBytes() {
#ifdef PLATFORM_WINDOWS
  MEMORYSTATUSEX ms{};
  ms.dwLength = sizeof(ms);
  if (!GlobalMemoryStatusEx(&ms)) return 0;
  return std::min<uint64_t>(ms.ullAvailPhys, ms.ullTotalPhys);
#elif defined(PLATFORM_LINUX)
  // Memory that programs can get, including the file cache; free pages alone
  // are a small part of it on a computer that has been running for a while.
  std::ifstream info("/proc/meminfo");
  std::stringstream text;
  text << info.rdbuf();
  if (const uint64_t bytes = ParseMemAvailable(text.str())) return bytes;
  long pages = sysconf(_SC_AVPHYS_PAGES);
  long pageSize = sysconf(_SC_PAGE_SIZE);
  return (pages > 0 && pageSize > 0) ? (uint64_t)pages * (uint64_t)pageSize : 0;
#elif defined(PLATFORM_MACOS)
  vm_statistics64_data_t vm{};
  mach_msg_type_number_t cnt = HOST_VM_INFO64_COUNT;
  if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vm, &cnt) !=
      KERN_SUCCESS)
    return 0;
  return ((uint64_t)vm.free_count + (uint64_t)vm.inactive_count) *
         (uint64_t)sysconf(_SC_PAGESIZE);
#else
  return 0;
#endif
}

constexpr size_t kChunkWords = (8u << 20) / sizeof(uint64_t); // 8 MiB per step
constexpr uint64_t kRandomBlock = 65536;                       // random reads per step
constexpr uint64_t kInvertLines = kChunkWords / RAM_LINE_WORDS; // lines per inversion step
constexpr size_t kMaxRecords = 8;

// Pages of the tested memory must stay resident: paged-out memory is not
// tested. Windows: raise the working-set quota by the tester's share and
// VirtualLock it (best effort; no large pages, they need a privilege).
// POSIX: ScopedMem already mlock()s; repeated here to learn the outcome.
#ifdef PLATFORM_WINDOWS
std::mutex s_lockMtx; // working-set quota changes of concurrent testers
#endif
#ifdef PLATFORM_WINDOWS
void LowerWorkingSetQuota(size_t bytes) {
  std::lock_guard<std::mutex> lk(s_lockMtx);
  HANDLE proc = GetCurrentProcess();
  SIZE_T mn = 0, mx = 0;
  if (GetProcessWorkingSetSize(proc, &mn, &mx) && mn > bytes && mx > bytes)
    SetProcessWorkingSetSize(proc, mn - bytes, mx - bytes);
}
#endif
bool LockTesterMemory(void *p, size_t bytes, std::wstring &how) {
#ifdef PLATFORM_WINDOWS
  {
    std::lock_guard<std::mutex> lk(s_lockMtx);
    HANDLE proc = GetCurrentProcess();
    SIZE_T mn = 0, mx = 0;
    if (!GetProcessWorkingSetSize(proc, &mn, &mx)) {
      how = L"not locked (working-set query failed, error " + std::to_wstring(GetLastError()) + L")";
      return false;
    }
    if (!SetProcessWorkingSetSize(proc, mn + bytes, mx + bytes)) {
      how = L"not locked (working-set quota not raised, error " + std::to_wstring(GetLastError()) +
            L")";
      return false;
    }
  }
  // Outside the mutex: locking zeroes every page, which the testers of the
  // all-core RAM phase do at the same time.
  if (!VirtualLock(p, bytes)) {
    const DWORD err = GetLastError();
    LowerWorkingSetQuota(bytes);
    how = L"not locked (VirtualLock error " + std::to_wstring(err) + L")";
    return false;
  }
  how = L"locked in memory (VirtualLock)";
  return true;
#else
  if (mlock(p, bytes) != 0) {
    how = L"not locked (mlock errno " + std::to_wstring(errno) + L")";
    return false;
  }
  how = L"locked in memory (mlock)";
  return true;
#endif
}

void UnlockTesterMemory(void *p, size_t bytes) {
#ifdef PLATFORM_WINDOWS
  VirtualUnlock(p, bytes);
  LowerWorkingSetQuota(bytes);
#else
  munlock(p, bytes);
#endif
}

// One tester's memory and resumable pass state. Guarded by `mtx`; the worker
// holding the matching Ram slot owns it for the duration of a slice.
struct RamTester {
  std::mutex mtx;
  ScopedMem mem{0};
  bool unavailable = false;  // allocation failed: not retried until released
  bool locked = false;       // LockTesterMemory succeeded
  size_t words = 0;
  size_t earlyGap = 0;       // words an ascending fill leads the early verify by
  uint64_t lines = 0, invertStep = 1;
  uint64_t baseIndex = 0;
  uint64_t threadSeed = 0;
  uint64_t pass = 0;
  RamPhase phases[kRamPhases] = {};
  int phaseCount = 0, phaseIdx = 0;
  uint64_t progress = 0;     // words (fill/verify/complement/burst), reads (random), lines (invert)
  size_t primaryVerified = 0; // contiguous prefix checked against the original pattern
  uint64_t invertPos = 0;    // next line of the random-order inversion
  uint64_t slices = 0;       // slices that touched the current pass
  double sec[kRamPhases] = {}; // active seconds per phase kind in the current pass
  uint64_t lastLogTick = 0;
  // Mismatches of the current pass: `errors` found, `recorded` listed in
  // `records`. Errors are reported when detected (ReportNew); `reported` /
  // `reportedRecords` say how many already reached the global counters, so an
  // interrupted or released pass never loses or double-counts one.
  size_t errors = 0, recorded = 0, reported = 0, reportedRecords = 0;
  PatternError records[kMaxRecords];

  RamPhase Phase() const { return phases[phaseIdx]; }
  void ResetPass() {
    phaseCount = RamPassPhases(pass, phases);
    phaseIdx = 0;
    progress = 0;
    primaryVerified = 0;
    invertPos = 0;
    slices = 0;
    for (double &s : sec) s = 0;
    errors = recorded = reported = reportedRecords = 0;
  }
  // Units of the current phase in a full pass.
  uint64_t PhaseTotal() const {
    switch (Phase()) {
    case RamPhase::Random: return RamRandomStepsFor(words);
    case RamPhase::Invert: return lines;
    default: return words;
    }
  }
};

std::mutex s_testersMtx;
std::vector<std::unique_ptr<RamTester>> s_testers;
std::atomic<uint64_t> s_poolBytes{0}; // all testers together (ConfigureRamPool)
std::atomic<int> s_poolTesters{1};

RamTester *GetRamTester(int idx, bool create) {
  std::lock_guard<std::mutex> lock(s_testersMtx);
  if (create && (size_t)idx >= s_testers.size()) s_testers.resize((size_t)idx + 1);
  if ((size_t)idx >= s_testers.size()) return nullptr;
  auto &tester = s_testers[(size_t)idx];
  if (create && !tester) tester = std::make_unique<RamTester>();
  return tester.get();
}

bool Allocate(RamTester &t, int idx, int count) {
  const uint64_t budget = s_poolBytes.load();
  const uint64_t total = budget ? budget : ComputeRamTestBytes();
  uint64_t share = (total / (uint64_t)std::max(1, count)) & ~(uint64_t)4095;
  if (share < RAM_MIN_SHARE) {
    g_App.Log(L"RAM tester " + std::to_wstring(idx) + L": not enough free memory (" +
              FmtBytes(share) + L"), coverage incomplete");
    NoteCoverageGap(ErrorSource::Ram, L"not enough free memory");
    return false;
  }
  const auto started = std::chrono::steady_clock::now();
  t.mem = ScopedMem((size_t)share);
  if (!t.mem) {
    g_App.Log(L"RAM tester " + std::to_wstring(idx) + L": allocation of " + FmtBytes(share) +
              L" failed, coverage incomplete");
    NoteCoverageGap(ErrorSource::Ram, L"allocation of " + FmtBytes(share) + L" failed");
    return false;
  }
  std::wstring lockHow;
  t.locked = LockTesterMemory(t.mem.ptr, (size_t)share, lockHow);
  t.words = (size_t)(share / sizeof(uint64_t));
  t.earlyGap = (size_t)(RamEarlyVerifyGapBytes(LargestL3Bytes()) / sizeof(uint64_t));
  t.lines = t.words / RAM_LINE_WORDS;
  t.invertStep = RamCoprimeStep(t.lines);
  t.baseIndex = (uint64_t)idx * (1ull << 40); // distinct address space per tester
  t.threadSeed = Mix64(GetTick() ^ ((uint64_t)idx << 40) ^ 0x52414D);
  t.pass = 0;
  t.lastLogTick = 0;
  t.ResetPass();
  AuxStatusSetRam(count, share, 0);
  g_App.Log(L"RAM tester " + std::to_wstring(idx) + L"/" + std::to_wstring(count) +
            L": allocated " + FmtBytes(share) + L" in " +
            std::to_wstring(std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - started)
                                .count()) +
            L" ms, " + lockHow + L" (pinned worker slot, " +
            std::to_wstring(RAM_RANDOM_CHAINS) + L" random-read chains, inversion stride " +
            std::to_wstring(t.invertStep) + L" of " + std::to_wstring(t.lines) + L" lines, early verify " +
            FmtBytes(t.earlyGap * sizeof(uint64_t)) + L" behind the fill (largest L3 " +
            FmtBytes(LargestL3Bytes()) + L"), " +
            (RamHasStreamingStores()
                 ? std::wstring(L"odd passes: descending streaming fill + burst phase")
                 : std::wstring(L"no streaming stores on this architecture: normal-store "
                                L"descending fill, burst phase skipped")) +
            L")");
  return true;
}

// Reports the mismatches found since the last call: newly listed words one by
// one, the unlisted rest as a count. Runs right after every verifying step, so
// a pass that is interrupted (pause, role change, stop) or released never holds
// unreported errors.
void ReportNew(RamTester &t, int idx, RamPhase found) {
  for (; t.reportedRecords < t.recorded; ++t.reportedRecords, ++t.reported) {
    const PatternError &e = t.records[t.reportedRecords];
    const std::wstring where = L"tester " + std::to_wstring(idx) + L" pass " +
                               std::to_wstring(t.pass) + L" " + RamPhaseName(found) + L" on " +
                               DescribeLp(CurrentJob().lp) + L" offset " + FmtHex64((e.index - t.baseIndex) * 8);
    if (e.transient)
      ReportHardwareError(ErrorSource::Ram, -1,
                          L"transient read error: " + where + L" expected " + FmtHex64(e.expected) +
                              L" first read " + FmtHex64(e.actual) + L", bits absent on retry " +
                              FmtHex64(e.transientMask));
    else
      ReportHardwareError(ErrorSource::Ram, -1,
                          where + L" expected " + FmtHex64(e.expected) + L" got " +
                              FmtHex64(e.actual) + L" (xor " + FmtHex64(e.expected ^ e.actual) +
                              L")");
  }
  if (t.errors > t.reported) {
    AddHardwareErrors(ErrorSource::Ram, -1, t.errors - t.reported);
    t.reported = t.errors;
  }
}

double Rate(double units, double sec) { return sec > 0 ? units / sec : 0.0; }

void FinishPass(RamTester &t, int idx) {
  if (t.errors > t.recorded) {
    g_App.Log(L"RAM ERROR: tester " + std::to_wstring(idx) + L" pass " +
              std::to_wstring(t.pass) + L": " + std::to_wstring(t.errors) +
              L" mismatching words in total (" + std::to_wstring(t.recorded) + L" listed)");
  }
  // First passes, then at most every 30 s (small test sizes finish a pass in
  // milliseconds), and always when errors were found.
  const uint64_t nowTick = GetTick();
  if (t.pass < 2 || t.errors || nowTick - t.lastLogTick >= 30000) {
    t.lastLogTick = nowTick;
    const double gib = (double)t.words * 8.0 / (1024.0 * 1024.0 * 1024.0);
    const double reads = (double)RamRandomStepsFor(t.words);
    auto sec = [&](RamPhase p) { return t.sec[(int)p]; };
    g_App.Log(Fmt("RAM tester %d pass %llu (%s): %.2f GiB, write %.1f GiB/s, verify %.1f GiB/s, "
                  "random %.1f M reads/s (%d chains), invert %.1f GiB/s, complement %.1f GiB/s, ",
                  idx, (unsigned long long)t.pass,
                  RamFillFor(t.pass) == RamFill::Ascending ? "ascending fill" : "descending streaming fill",
                  gib, Rate(gib, sec(RamPhase::Fill)), Rate(gib, sec(RamPhase::Verify)),
                  Rate(reads, sec(RamPhase::Random)) / 1e6, RAM_RANDOM_CHAINS,
                  Rate(gib, sec(RamPhase::Invert)), Rate(gib, sec(RamPhase::Complement))) +
              (RamHasStreamingStores()
                   ? Fmt("burst %.1f GiB/s, ", Rate(gib, sec(RamPhase::Burst)))
                   : std::wstring(L"burst skipped, ")) +
              Fmt("%llu slice(s), errors %llu", (unsigned long long)t.slices,
                  (unsigned long long)t.errors));
  }
  AuxStatusSetRam(-1, 0, 1);
  ++t.pass;
  t.ResetPass();
}

// One bounded step of the current phase; returns true when the phase ended.
void VerifyRamChunk(RamTester &t, const uint64_t *p, size_t start, uint64_t seed, uint64_t invert) {
  const size_t n = std::min(kChunkWords, t.words - start);
  t.errors += VerifyPattern(p + start, n, t.baseIndex + start, seed, invert,
                            t.records, kMaxRecords, &t.recorded);
  CountRamVerified(n * sizeof(uint64_t));
}

bool RunStep(RamTester &t, uint64_t *p, uint64_t seed, uint64_t invert) {
  const uint64_t total = t.PhaseTotal();
  switch (t.Phase()) {
  case RamPhase::Fill: {
    const size_t n = std::min<size_t>(kChunkWords, t.words - (size_t)t.progress);
    if (RamFillFor(t.pass) == RamFill::Ascending) {
      FillPatternMode(p + t.progress, n, t.baseIndex + t.progress, seed, invert, RamFill::Ascending);
    } else { // chunks from the top down, each written top down
      const size_t at = t.words - (size_t)t.progress - n;
      FillPatternMode(p + at, n, t.baseIndex + at, seed, invert, RamFill::DescendingStream);
    }
    t.progress += n;
    break;
  }
  case RamPhase::Verify:
  case RamPhase::Complement: {
    const size_t n = std::min<size_t>(kChunkWords, t.words - (size_t)t.progress);
    const uint64_t expectInvert = t.Phase() == RamPhase::Complement ? ~invert : invert;
    VerifyRamChunk(t, p, (size_t)t.progress, seed, expectInvert);
    t.progress += n;
    if (t.Phase() == RamPhase::Verify) t.primaryVerified = (size_t)t.progress;
    break;
  }
  case RamPhase::Random: {
    const uint64_t n = std::min<uint64_t>(kRandomBlock, total - t.progress);
    t.errors += RandomVerify(p, t.words, t.baseIndex, seed, invert, n,
                             Mix64(seed ^ 0x57414C4B) + t.progress, t.records, kMaxRecords,
                             &t.recorded);
    CountRamVerified(n * sizeof(uint64_t));
    t.progress += n;
    break;
  }
  case RamPhase::Invert: {
    const uint64_t n = std::min<uint64_t>(kInvertLines, total - t.progress);
    t.errors += InvertLinesRandomOrder(p, t.lines, t.baseIndex, seed, invert, t.invertStep,
                                       &t.invertPos, n, t.records, kMaxRecords, &t.recorded);
    CountRamVerified(n * RAM_LINE_WORDS * sizeof(uint64_t));
    t.progress += n;
    break;
  }
  case RamPhase::Burst: {
    const size_t n = std::min<size_t>(kChunkWords, t.words - (size_t)t.progress);
    t.errors += BurstWriteVerify(p + t.progress, n, t.baseIndex + t.progress, seed, invert,
                                 t.records, kMaxRecords, &t.recorded);
    CountRamVerified(n * sizeof(uint64_t));
    t.progress += n;
    break;
  }
  }
  return t.progress >= total;
}
} // namespace

uint64_t ParseMemAvailable(const std::string &meminfo) {
  const size_t at = meminfo.find("MemAvailable:");
  if (at == std::string::npos || (at && meminfo[at - 1] != '\n')) return 0;
  std::istringstream line(meminfo.substr(at + 13));
  uint64_t kib = 0;
  std::string unit;
  return line >> kib >> unit && unit == "kB" ? kib << 10 : 0;
}

int RamThreadCountFor(int logicalCpus) {
  // More testers on big CPUs: one core cannot keep a large memory system busy.
  return logicalCpus >= 32 ? 4 : logicalCpus >= 24 ? 3 : logicalCpus >= 8 ? 2 : 1;
}

uint64_t ComputeRamTestBytes() {
  uint64_t avail = AvailablePhysicalBytes();
  uint64_t bytes;
  if (g_RunOpts.ramBytes > 0)
    bytes = std::min<uint64_t>(g_RunOpts.ramBytes, avail * 9 / 10);
  else if (g_App.mode.load() == MODE_DYNAMIC)
    bytes = std::min<uint64_t>(avail * 7 / 10, 16ull << 30); // 8 s phases: bounded
  else
    bytes = avail * 7 / 10; // steady: the whole free memory is worth testing
  if (avail == 0)
    bytes = std::min<uint64_t>(g_RunOpts.ramBytes ? g_RunOpts.ramBytes : (1ull << 30),
                               1ull << 30);
  return bytes & ~(uint64_t)(1024 * 1024 - 1);
}

AuxStatus GetAuxStatus() {
  std::lock_guard<std::mutex> lk(s_statusMtx);
  return s_status;
}

int RamPoolTestersFor(int fastCores, int mixed, uint64_t bytes) {
  const int bySize = (int)std::min<uint64_t>(bytes / RAM_POOL_MIN_SHARE, RAM_MAX_TESTERS);
  return std::max({1, mixed, std::min(fastCores, bySize)});
}

void ConfigureRamPool(uint64_t bytes, int testers) {
  const int wanted = std::max(1, testers);
  const int count = bytes ? (int)std::clamp<uint64_t>(bytes / RAM_MIN_SHARE, 1, (uint64_t)wanted) : wanted;
  s_poolBytes = bytes;
  s_poolTesters = count;
  if (bytes)
    g_App.Log(L"RAM testers: " + std::to_wstring(count) +
              (count < wanted ? L" instead of " + std::to_wstring(wanted) + L" (at least " + FmtBytes(RAM_MIN_SHARE) + L" each)"
                              : std::wstring()) +
              L" share " + FmtBytes(bytes) + L" (fixed at the start of the run)");
}

int RamPoolTesters() { return s_poolTesters.load(); }

void AuxStatusSetRam(int threads, uint64_t bytesDelta, uint64_t passesDelta) {
  std::lock_guard<std::mutex> lk(s_statusMtx);
  if (threads >= 0) s_status.ramThreads = threads;
  s_status.ramBytes += bytesDelta;
  s_status.ramPasses += passesDelta;
}

void AuxStatusSetIo(bool ready, uint64_t readsDelta) {
  std::lock_guard<std::mutex> lk(s_statusMtx);
  s_status.ioReady = ready;
  s_status.ioReads += readsDelta;
}

void AuxStatusReset() {
  std::lock_guard<std::mutex> lk(s_statusMtx);
  s_status = AuxStatus{};
}

bool RunRamTesterSlice(int workerIdx, int testerIdx, int testerCount, uint64_t maxSteps) {
  if (testerIdx < 0 || testerIdx >= testerCount) return true; // stale role snapshot
  RamTester &t = *GetRamTester(testerIdx, true);
  std::lock_guard<std::mutex> lk(t.mtx);
  // ReleaseAuxResources withdraws the role before taking this lock: never
  // (re)allocate for a stale role.
  const WorkAssignment a = WorkAssignment::Unpack(g_App.assignment.load(std::memory_order_acquire));
  if (RamPoolIndexOf(workerIdx, a, testerCount) != testerIdx)
    return true;
  if (t.unavailable) return false;
  if (!t.mem && !Allocate(t, testerIdx, testerCount)) {
    t.unavailable = true;
    return false;
  }
  BeginJob(JOB_WORKLOAD_RAM, t.pass, testerIdx);
  ++t.slices;

  uint64_t *p = t.mem.As<uint64_t>();
  const uint64_t seed = Mix64(t.threadSeed + t.pass);
  const uint64_t invert = (t.pass & 1) ? ~0ull : 0ull; // moving inversions
  // The next load can keep this worker on RAM with another tester: leave this
  // one for its new owner, which would otherwise wait for the rest of the pass.
  auto mine = [&] {
    return RamPoolIndexOf(workerIdx, WorkAssignment::Unpack(g_App.assignment.load(std::memory_order_acquire)),
                          testerCount) == testerIdx;
  };
  for (uint64_t step = 0; step < maxSteps && !StopRequested() && mine(); ++step) {
    const auto t0 = std::chrono::steady_clock::now();
    const size_t errorsBefore = t.errors;
    // On ascending passes, interleave verification of old regions with the
    // initial fill. Keep a gap before revisiting an already written region.
    const bool early = t.Phase() == RamPhase::Fill && RamFillFor(t.pass) == RamFill::Ascending &&
                       t.progress - t.primaryVerified > t.earlyGap;
    const RamPhase ph = early ? RamPhase::Verify : t.Phase();
    bool phaseDone = false;
    if (early) {
      VerifyRamChunk(t, p, t.primaryVerified, seed, invert);
      t.primaryVerified += kChunkWords;
    } else {
      phaseDone = RunStep(t, p, seed, invert);
    }
    t.sec[(int)ph] += std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    if (t.errors != errorsBefore) [[unlikely]]
      ReportNew(t, testerIdx, ph);
    if (phaseDone) {
      t.progress = 0;
      if (++t.phaseIdx >= t.phaseCount) {
        FinishPass(t, testerIdx);
        break; // one pass per slice: the worker re-checks its role between passes
      }
      if (t.Phase() == RamPhase::Verify) t.progress = t.primaryVerified;
    }
  }
  // An interrupted pass keeps its state: the next slice (possibly on another
  // worker) resumes it, so verification never compares against a partial write.
  return true;
}

bool ReleaseRamTesters() {
  std::lock_guard<std::mutex> testersLock(s_testersMtx);
  bool any = false;
  for (size_t idx = 0; idx < s_testers.size(); ++idx) {
    if (!s_testers[idx]) continue;
    RamTester &t = *s_testers[idx];
    std::lock_guard<std::mutex> lk(t.mtx);
    if (t.mem && (t.progress || t.phaseIdx)) {
      // Diagnostics only: errors of the unfinished pass were reported when found.
      const uint64_t total = t.PhaseTotal();
      g_App.Log(Fmt("RAM tester %d released mid-pass: pass %llu, ", (int)idx,
                    (unsigned long long)t.pass) +
                RamPhaseName(t.Phase()) +
                Fmt(" %.0f%%, %llu MiB checked in primary verify, %llu error(s) this pass (all reported)",
                    total ? 100.0 * (double)t.progress / (double)total : 0.0,
                    (unsigned long long)(t.primaryVerified * sizeof(uint64_t) >> 20),
                    (unsigned long long)t.errors));
    }
    if (t.mem) {
      if (t.locked) UnlockTesterMemory(t.mem.ptr, t.mem.sz);
      t.locked = false;
      AuxStatusSetRam(-1, (uint64_t)0 - (uint64_t)t.mem.sz, 0);
      t.mem.Release();
      t.mem.sz = 0;
      any = true;
    }
    any = any || t.unavailable;
    t.unavailable = false;
    t.words = 0;
    t.lines = 0;
    t.pass = 0;
    t.ResetPass();
  }
  return any;
}

bool RamTesterCorruptForTest(int testerIdx, uint64_t wordIdx, uint64_t xorMask) {
  if (testerIdx < 0) return false;
  RamTester *tester = GetRamTester(testerIdx, false);
  if (!tester) return false;
  RamTester &t = *tester;
  std::lock_guard<std::mutex> lk(t.mtx);
  if (!t.mem || wordIdx >= t.words) return false;
  t.mem.As<uint64_t>()[wordIdx] ^= xorMask;
  return true;
}
