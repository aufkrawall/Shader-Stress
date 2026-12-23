// SelfTestFaults.cpp - --self-test units for faults that leave no wrong result:
// the record of an unfinished run, stalled workers, the first-error report and
// the known reference values.
#include "core/RunJournal.h"
#include "engine/StallDetector.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <cmath>
#include <string>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
void TestJournal(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  JournalRecord r;
  r.load = L"Dynamic, phase 9/16 (Hot drop), CPU 6 (core 3, SMT 0)";
  r.elapsedSec = 754;
  r.errors = 2;
  r.epochSec = 1800000000;
  const std::string text = FormatJournal(r);
  const auto back = ParseJournal(text);
  Check(text.size() == JOURNAL_BYTES && back && back->load == r.load && back->elapsedSec == 754 &&
            back->errors == 2 && back->epochSec == r.epochSec,
        "journal: record survives the round trip in one sector", text);
  JournalRecord big = r;
  big.load = std::wstring(2000, L'é') + L"\n";
  const std::string cut = FormatJournal(big);
  const auto cutBack = ParseJournal(cut);
  Check(cut.size() == JOURNAL_BYTES && cutBack && cutBack->errors == 2 &&
            cutBack->load.find(L'�') == std::wstring::npos && cutBack->load.size() > 100,
        "journal: a long load text is cut at a whole character");
  Check(!ParseJournal("") && !ParseJournal(std::string(JOURNAL_BYTES, '\0')) &&
            !ParseJournal(text.substr(0, 60)) && !ParseJournal("ShaderStress run in progress\nepoch=x\n"),
        "journal: empty, zeroed and torn files are ignored");
  // The system started after the last entry: freeze, reboot or power loss.
  const std::wstring reboot = DescribeUnfinishedRun(r, r.epochSec + 40);
  const std::wstring killed = DescribeUnfinishedRun(r, r.epochSec - 5000);
  const std::wstring unknown = DescribeUnfinishedRun(r, 0);
  Check(reboot.find(L"the computer restarted") != std::wstring::npos &&
            reboot.find(L"00:12:34") != std::wstring::npos && reboot.find(r.load) != std::wstring::npos &&
            killed.find(L"the program ended") != std::wstring::npos &&
            unknown.find(L"the program ended") != std::wstring::npos,
        "journal: notice tells a restart of the computer from a closed program", ToNarrow(reboot));
  // Regression: loads that never change kept their first entry (0 s, 0 errors).
  Check(!JournalDue(9999, 3, 3) && JournalDue(10000, 3, 3) && !JournalDue(999, 4, 3) && JournalDue(1000, 4, 3),
        "journal: an unchanged load is written every 10 s, a new error within about a second");
}

void TestStallDetector(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  StallDetector detector(3, 1000);
  // Polls and jobs move together here; TestEndlessJobs tells them apart.
  struct {
    StallDetector &d;
    StallEvent Observe(size_t i, bool expected, uint64_t beats) { return d.Observe(i, expected, beats, beats); }
    void Reset() { d.Reset(); }
  } d{detector};
  bool quiet = true;
  for (uint64_t beat = 1; beat <= 20; ++beat) quiet &= d.Observe(0, true, beat) == StallEvent::None;
  Check(quiet, "stall: a polling worker is never reported");
  // Parked by a pause or without a role for any time: not a stall.
  for (int i = 0; i < 50; ++i) quiet &= d.Observe(0, false, 20) == StallEvent::None;
  Check(quiet, "stall: checks of a parked or idle worker do not count");
  const bool first = d.Observe(0, true, 20) == StallEvent::None && d.Observe(0, true, 20) == StallEvent::None;
  // A burst pattern pauses between the checks: the count goes on.
  const bool between = d.Observe(0, false, 20) == StallEvent::None;
  Check(first && between && d.Observe(0, true, 20) == StallEvent::Stalled &&
            d.Observe(0, true, 20) == StallEvent::None,
        "stall: no progress over the limit is reported once");
  Check(d.Observe(1, true, 20) == StallEvent::None && d.Observe(0, true, 21) == StallEvent::Recovered &&
            d.Observe(0, true, 21) == StallEvent::None,
        "stall: workers are tracked separately and a continued one is told");
  // A worker that still hangs in the next run of the GUI counts there as well.
  for (int i = 0; i < 5; ++i) d.Observe(2, true, 7);
  const bool silent = d.Observe(2, true, 7) == StallEvent::None;
  d.Reset();
  int reports = 0;
  for (int i = 0; i < 4; ++i) reports += d.Observe(2, true, 7) == StallEvent::Stalled;
  Check(silent && reports == 1, "stall: a new run reports a hanging worker again", std::to_string(reports));

  // The progress counter is what the kernels' stop checks advance.
  const JobContext saved = CurrentJob();
  Worker w;
  CurrentJob().slot = &w;
  CurrentJob().preemptible = false;
  BeginJob(WL_SCALAR, 77, 4);
  BeginJob(WL_SCALAR, 77, 5);
  const uint64_t before = w.beats.load(), jobs = w.jobs.load();
  RunComputeWorkload(WL_SCALAR, 77, 50);
  const uint64_t kernel = w.beats.load();
  RunComputeWorkload(WL_SCALAR_SIM, 77, 500);
  const uint64_t sim = w.beats.load();
  const std::wstring job = DescribeWorkerJob(w);
  CurrentJob() = saved;
  Check(kernel > before && sim > kernel && jobs == 2, "stall: jobs count progress at every stop check",
        std::to_string(kernel - before) + " / " + std::to_string(sim - kernel));
  Check(job.find(L"--repro 77 5 --isa scalar") != std::wstring::npos,
        "stall: another thread can name the job of a worker", ToNarrow(job));
}

// Regression: a job whose amount of work was corrupted kept polling for a stop,
// so its worker looked alive for ever and nothing was reported.
void TestEndlessJobs(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  StallDetector d(3, 5);
  uint64_t beat = 0;
  auto poll = [&](uint64_t job, bool expected = true) { return d.Observe(0, expected, ++beat, job); };
  bool quiet = true;
  for (uint64_t job = 1; job <= 10; ++job) // four checks per job: long, but they end
    for (int i = 0; i < 5; ++i) quiet &= poll(job) == StallEvent::None;
  for (int i = 0; i < 20; ++i) quiet &= poll(11, false) == StallEvent::None; // parked by a pause
  Check(quiet, "stall: long and parked jobs are not reported");
  int events = 0;
  StallEvent seen = StallEvent::None;
  for (int i = 0; i < 20; ++i)
    if (const StallEvent e = poll(11); e != StallEvent::None) ++events, seen = e;
  Check(events == 1 && seen == StallEvent::Endless && poll(12) == StallEvent::Recovered,
        "stall: a job that polls but never ends is reported once", std::to_string(events));
  // Without polls the earlier limit applies, and it stays one report.
  events = 0;
  for (int i = 0; i < 20; ++i) events += d.Observe(0, true, beat, 12) != StallEvent::None;
  Check(events == 1, "stall: a hanging job is not reported a second time as endless", std::to_string(events));
}

void TestKnownGoldens(SelfCheckFn check) {
  bool ok = true;
  std::string detail;
  int known = 0;
  for (int type : {(int)WL_SCALAR, (int)WL_AVX2, (int)WL_AVX512, (int)WL_SCALAR_SIM, (int)WL_SIMD_MIX}) {
    const uint64_t want = KnownGoldenValue(type);
    if (!want || ((type == WL_AVX2 || type == WL_SIMD_MIX) && !(g_Cpu.hasAVX2 && g_Cpu.hasFMA)) ||
        (type == WL_AVX512 && !g_Cpu.hasAVX512F))
      continue;
    const GoldenInput in = GoldenInputFor(type);
    const uint64_t got = RunComputeWorkload((WorkloadType)type, in.seed, in.complexity);
    ++known;
    if (got != want) {
      ok = false;
      detail += std::string(WorkloadCliName(type)) + " " + ToNarrow(FmtHex64(got)) + " ";
    }
  }
  check(ok, "golden: built-in reference values match this build", detail + std::to_string(known) + " checked");
}

void TestSimdMix(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  const bool usable = g_Cpu.hasAVX2 && g_Cpu.hasFMA;
  Check(NormalizeWorkloadSelection(WL_SIMD_MIX) == (usable ? WL_SIMD_MIX : WL_SCALAR),
        "simd-mix: needs AVX2, otherwise the 128-bit kernel runs");
  if (!usable) return;
#if defined(__x86_64__) || defined(_M_X64)
  KernelDiag d;
  const uint64_t clean = SimdMixKernel(9, 200, &d);
  Check(clean == SimdMixKernel(9, 200, nullptr) && clean == RunComputeWorkload(WL_SIMD_MIX, 9, 200) &&
            clean != SimdMixKernel(10, 200, nullptr) && clean != SimdMixKernel(9, 220, nullptr),
        "simd-mix: deterministic, depends on seed and size");
  KernelDiag longRun;
  SimdMixKernel(9, 3000, &longRun);
  const double drift = std::fabs(longRun.energyOut - longRun.energyIn) / longRun.energyIn;
  Check(!longRun.nonFinite && longRun.maxAbs > 0.05 && longRun.maxAbs < 16 && drift < 1e-4,
        "simd-mix: floats stay finite and keep their energy", std::to_string(drift));
  // One flipped bit must reach the checksum: every bit of the integer half, and
  // all but the lowest mantissa bits of the floats (those can be rounded away).
  const uint64_t unflipped = SimdMixKernel(9, 40, nullptr);
  int lost = 0, flips = 0;
  std::string where;
  for (size_t word = 5; word < SYNTH_BUF_DOUBLES; word += 2113)
    for (int bit : {3, 14, 21, 30, 39, 46, 55, 63}) {
      if (word < SYNTH_BUF_DOUBLES / 2 && bit % 32 < 14) continue;
      KernelDiag f;
      f.flipWord = word;
      f.flipXor = 1ull << bit;
      f.flipPass = 2;
      ++flips;
      if (SimdMixKernel(9, 40, &f) == unflipped) {
        ++lost;
        where = std::to_string(word) + " bit " + std::to_string(bit);
      }
    }
  Check(lost == 0, "simd-mix: a single flipped bit changes the checksum",
        std::to_string(lost) + " of " + std::to_string(flips) + " lost, last at " + where);
#endif
}
} // namespace

void RunFaultSelfTests(void (*check)(bool ok, const char *name, const std::string &detail)) {
  TestJournal(check);
  TestStallDetector(check);
  TestEndlessJobs(check);
  TestKnownGoldens(check);
  TestSimdMix(check);
}
