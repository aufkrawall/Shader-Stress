// SelfTestFaults.cpp - --self-test units for faults that leave no wrong result:
// the record of an unfinished run, stalled workers, the first-error report and
// the known reference values.
#include "core/RunJournal.h"
#include "engine/StallDetector.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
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
}

void TestStallDetector(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  StallDetector d(3);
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

  // The progress counter is what the kernels' stop checks advance.
  const JobContext saved = CurrentJob();
  Worker w;
  CurrentJob().slot = &w;
  CurrentJob().preemptible = false;
  BeginJob(WL_SCALAR, 77, 5);
  const uint64_t before = w.beats.load();
  RunComputeWorkload(WL_SCALAR, 77, 50);
  const uint64_t kernel = w.beats.load();
  RunComputeWorkload(WL_SCALAR_SIM, 77, 500);
  const uint64_t sim = w.beats.load();
  const std::wstring job = DescribeWorkerJob(w);
  CurrentJob() = saved;
  Check(kernel > before && sim > kernel, "stall: jobs count progress at every stop check",
        std::to_string(kernel - before) + " / " + std::to_string(sim - kernel));
  Check(job.find(L"--repro 77 5 --isa scalar") != std::wstring::npos,
        "stall: another thread can name the job of a worker", ToNarrow(job));
}

void TestKnownGoldens(SelfCheckFn check) {
  bool ok = true;
  std::string detail;
  int known = 0;
  for (int type : {(int)WL_SCALAR, (int)WL_AVX2, (int)WL_SCALAR_SIM}) {
    const uint64_t want = KnownGoldenValue(type);
    if (!want || (type == WL_AVX2 && !(g_Cpu.hasAVX2 && g_Cpu.hasFMA))) continue;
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
} // namespace

void RunFaultSelfTests(void (*check)(bool ok, const char *name, const std::string &detail)) {
  TestJournal(check);
  TestStallDetector(check);
  TestKnownGoldens(check);
}
