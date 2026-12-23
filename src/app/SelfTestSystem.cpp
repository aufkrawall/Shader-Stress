// SelfTestSystem.cpp - --self-test units for the surroundings of a run: kept
// logs, leftover storage files, timer resolution, temporary system settings,
// CPU numbers in hardware error reports, log limits and coverage notes.
#include "app/Cli.h"
#include "core/RunJournal.h"
#include "core/SettingOverride.h"
#include "core/Topology.h"
#include "core/WheaMonitor.h"
#include "engine/AuxStress.h"
#include "engine/Scheduler.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <string>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
bool Exists(const std::wstring &path) { return (bool)std::ifstream(ToNarrow(path)); }

void WriteText(const std::wstring &path, const std::string &text) { std::ofstream(ToNarrow(path)) << text; }

std::string ReadText(const std::wstring &path) {
  std::stringstream s;
  s << std::ifstream(ToNarrow(path)).rdbuf();
  return s.str();
}

std::wstring TempFolder() {
  const std::wstring file = IoTempFilePath(L"system");
  return file.substr(0, file.find_last_of(L"\\/") + 1);
}

// Regression: every start emptied the log, also the --repro start that an error
// message suggests, and with it the only record of the error.
void TestLogEvidence(SelfCheckFn check) {
  auto holds = [](const char *text) {
    std::istringstream log(text);
    return LogHasEvidence(log);
  };
  check(holds("a\n[12:00:00.000] CPU ERROR: result mismatch\nb\n") && holds("[1] RAM ERROR: x\n") &&
            holds("[1] I/O ERROR: x\n") && holds("[CRASH] see Crash_1\n") &&
            holds("[1] WHEA: Windows reported a corrected CPU error (event 19)\n") &&
            !holds("[1] Health: errors 0 (CPU 0, RAM 0, I/O 0)\n[1] WHEA: watching the Windows log for hardware errors\n") &&
            !holds("[1] Repro result 0x1 MISMATCH re-run 0x2\n") && !holds(""),
        "log: kept for the next start when it holds errors, crashes or hardware error reports", "");
  // Regression: KeepLog deleted the previous log before rename succeeded, losing it
  // if the current log was missing or held open by another process.
  const std::wstring cur = IoTempFilePath(L"log_cur"), prev = IoTempFilePath(L"log_prev");
  const std::string curA = ToNarrow(cur), prevA = ToNarrow(prev);
  std::remove(curA.c_str());
  WriteText(prev, "old-evidence");
  bool kept = !KeepLogFile(curA.c_str(), prevA.c_str()) && ReadText(prev) == "old-evidence";
  WriteText(cur, "new-evidence");
#ifdef PLATFORM_WINDOWS
  HANDLE lock = CreateFileA(curA.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
  if (lock != INVALID_HANDLE_VALUE) {
    kept &= !KeepLogFile(curA.c_str(), prevA.c_str()) && ReadText(prev) == "old-evidence";
    CloseHandle(lock);
  }
#endif
  kept &= KeepLogFile(curA.c_str(), prevA.c_str()) && ReadText(prev) == "new-evidence" && !Exists(cur);
  check(kept, "log: keeping a log never deletes the previous one when the move fails", ReadText(prev));
  std::remove(curA.c_str());
  std::remove(prevA.c_str());
  // Regression: the file for starts next to a running test lost its errors.
  const LogPlan second = PrepareLog(false);
  check(second.append && std::string(second.file) == "ShaderStress-second.log" && !second.note.empty(),
        "log: a start next to a running test adds to the second log", second.file);
}

// Regression: after a freeze or power loss the storage test file stayed for good.
void TestLeftoverFiles(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  bool names = IoFileOwner(L"ShaderStress_io_1234.tmp") == 1234 && IoFileOwner(L"ShaderStress_io_15_1234.tmp") == 1234;
  for (const wchar_t *other : {L"ShaderStress_io_.tmp", L"ShaderStress_io_12x.tmp", L"ShaderStress_io__5.tmp",
                               L"ShaderStress_io_1_2_3.tmp", L"ShaderStress_iox_12.tmp", L"ShaderStress_io_12.tmp.bak",
                               L"ShaderStress_selftest_12.tmp", L"x_ShaderStress_io_12.tmp", L"",
                               L"ShaderStress_io_99999999999999999999.tmp"})
    names &= IoFileOwner(other) == 0;
  Check(names, "leftover files: only names of storage test files are accepted");
  // Beyond the range of process numbers: certainly not running.
  const std::wstring folder = TempFolder(), dead = folder + L"ShaderStress_io_3_4294967291.tmp",
                     foreign = folder + L"ShaderStress_io_note_4294967291.tmp";
  const std::wstring reused = IoTempFilePath(L"io_9"); // an earlier program had this process's number
  WriteText(dead, "x");
  WriteText(reused, "x");
  WriteText(foreign, "x");
#ifdef PLATFORM_WINDOWS
  const std::wstring alive = folder + L"ShaderStress_io_4.tmp"; // the System process
#else
  const std::wstring alive = folder + L"ShaderStress_io_1.tmp"; // init
#endif
  const bool had = Exists(alive);
  if (!had) WriteText(alive, "x");
  const int removed = RemoveLeftoverIoFiles();
  Check(removed >= 2 && !Exists(dead) && !Exists(reused) && Exists(foreign) && Exists(alive),
        "leftover files: deleted when their program is gone, kept when it runs", std::to_string(removed) + " removed");
  std::remove(ToNarrow(foreign).c_str());
  if (!had) std::remove(ToNarrow(alive).c_str());
}

// Regression (Linux as root): the performance governor stayed set after the run.
void TestSettingOverride(SelfCheckFn check) {
  const std::wstring a = IoTempFilePath(L"setting_a"), b = IoTempFilePath(L"setting_b");
  WriteText(a, "powersave\n");
  WriteText(b, "performance\n");
  SettingOverride o;
  const std::string pathA = ToNarrow(a), pathB = ToNarrow(b);
  bool ok = o.Set(pathA, "performance") && o.Set(pathA, "balance") && o.Set(pathB, "performance") &&
            !o.Set(pathA + ".missing", "x") && !Exists(a + L".missing");
  ok &= ReadText(a) == "balance" && o.Restore() == 1 && ReadText(a) == "powersave" && o.Restore() == 0;
  check(ok && ReadText(b) == "performance\n", "settings: the first value comes back, unchanged ones are not touched", ReadText(a));
  std::remove(pathA.c_str());
  std::remove(pathB.c_str());
}

void TestMemInfo(SelfCheckFn check) {
  check(ParseMemAvailable("MemTotal:  32 kB\nMemFree:  1000 kB\nMemAvailable:   24000000 kB\nBuffers: 5 kB\n") == 24000000ull << 10 &&
            ParseMemAvailable("MemTotal: 32 kB\nMemFree: 1000 kB\n") == 0 && ParseMemAvailable("") == 0 &&
            ParseMemAvailable("MemAvailable: x kB\n") == 0 && ParseMemAvailable("MemAvailable: 5\n") == 0,
        "ram: Linux memory size counts the file cache as available", "");
#ifdef PLATFORM_LINUX
  check(ParseMemAvailable(ReadText(L"/proc/meminfo")) > 0, "ram: this kernel reports the available memory", "");
#endif
}

void TestApicIds(SelfCheckFn check) {
  // Regression: when max_leaf >= 0xB but leaf 0xB returns EBX == 0 (e.g. AMD
  // Zen 1 or VMs), leaf 1 EBX[31:24] must be used instead of leaf 0xB EBX.
  check(ApicIdFromCpuid(true, 1, 42, 7u << 24) == 42 && ApicIdFromCpuid(true, 0, 0, 7u << 24) == 7 &&
            ApicIdFromCpuid(false, 1, 42, 5u << 24) == 5,
        "topology: APIC ID falls back to CPUID leaf 1 when leaf 0xB is empty", "");
#if defined(__x86_64__) || defined(_M_X64)
  const CpuTopology &t = GetTopology();
  if (!t.pinningSupported) return;
  size_t found = 0;
  std::vector<int> hits(t.cpus.size(), 0);
  for (uint32_t id = 0; id < 65536 && found < t.cpus.size(); ++id) {
    const int lp = LpOfApicId(id);
    for (size_t i = 0; i < t.cpus.size(); ++i)
      if (t.cpus[i].lp == lp) ++hits[i], ++found;
  }
  const bool unique = std::all_of(hits.begin(), hits.end(), [](int h) { return h == 1; });
  check(unique && LpOfApicId(0xFFFFFFF0u) == -1, "topology: every CPU has its own APIC ID", std::to_string(found) + " found");
  WheaEvent e;
  e.kind = WheaKind::Cpu;
  e.detail = L"ApicId 0x0, MCABank 5, ErrorType 9";
  NameWheaCpu(e);
  const bool unnamed = e.detail == L"ApicId 0x0, MCABank 5, ErrorType 9"; // no ID parsed
  for (uint32_t id = 0; id < 65536 && e.apicId < 0; ++id)
    if (LpOfApicId(id) == t.cpus.back().lp) e.apicId = id;
  NameWheaCpu(e);
  check(unnamed && e.detail == L"ApicId 0x0 = " + DescribeLp(t.cpus.back().lp) + L", MCABank 5, ErrorType 9",
        "whea: a CPU error names the logical CPU and core next to ApicId", ToNarrow(e.detail));
#endif
  (void)check;
}

void TestErrorLimits(SelfCheckFn check) {
  int lines = 0;
  for (uint64_t n = 1; n <= 1000000; ++n) lines += ErrorWorthLogging(n);
  check(ErrorWorthLogging(1) && ErrorWorthLogging(100) && !ErrorWorthLogging(101) && ErrorWorthLogging(200) &&
            ErrorWorthLogging(1000) && !ErrorWorthLogging(1100) && ErrorWorthLogging(1000000) && lines < 150,
        "errors: a flood of errors is counted, not written line by line", std::to_string(lines) + " lines per million");

  // Regression: words that were only added up used up the lines of later, different
  // faults; so did the errors of another core. Verdicts were not limited at all.
  const uint64_t savedErrors = g_App.errors.load();
  auto logged = [](const wchar_t *text) {
    int n = 0;
    for (const std::wstring &line : g_App.GetLogHistorySnapshot()) n += line.find(text) != std::wstring::npos;
    return n;
  };
  constexpr int kCpuA = 70001, kCpuB = 70002; // no real CPU
  AddHardwareErrors(ErrorSource::Ram, -1, 5000);
  ReportHardwareError(ErrorSource::Ram, -1, L"limit test: RAM word after a burst");
  for (int i = 0; i < 250; ++i) {
    ReportHardwareError(ErrorSource::Cpu, kCpuA, L"limit test: flood");
    LogErrorVerdict(kCpuA, L"limit test: verdict");
  }
  ReportHardwareError(ErrorSource::Cpu, kCpuB, L"limit test: second core");
  ReportHardwareError(ErrorSource::Cpu, kCpuA, L"limit test: stalled", true);
  g_App.errors = savedErrors;
  check(logged(L"RAM word after a burst") == 1 && logged(L"limit test: second core") == 1 &&
            logged(L"limit test: stalled") == 1,
        "errors: a burst leaves room for other faults, other cores and rare reports", "");
  check(logged(L"limit test: flood") == 101 && logged(L"limit test: verdict") == 101 &&
            logged(L"[report 200 of this kind") == 2,
        "errors: error lines and dispute verdicts are both limited",
        std::to_string(logged(L"limit test: flood")) + " / " + std::to_string(logged(L"limit test: verdict")));

  // Regression: a storage or RAM tester that could not work left no trace in the
  // results, and the run counted as passed.
  bool untested = false;
  const bool none = FormatCoverageGaps(&untested).empty() && !untested;
  const uint64_t errors = g_App.errors.load();
  NoteCoverageGap(ErrorSource::Ram, L"first");
  NoteCoverageGap(ErrorSource::Ram, L"second");
  const std::wstring text = FormatCoverageGaps(&untested);
  // Earlier units checked RAM, so this one counts as partly tested.
  const bool partly = GetVerifyStats().ramBytesVerified > 0;
  ClearCoverageGaps();
  check(none && untested == !partly && text == std::wstring(L"Coverage incomplete: RAM ") + (partly ? L"only partly tested" : L"NOT tested") + L" (first)" &&
            g_App.errors.load() == errors && CoverageGaps().empty(),
        "coverage: a tester that cannot work is told once, with the first reason, not as an error", ToNarrow(text));

  // Regression: --test-fault wrong used to shorten EndlessJobChecks to 2 s.
  const TestFault savedFault = g_RunOpts.testFault;
  g_RunOpts.testFault = TestFault::WrongResult;
  const bool wrongNormal = StallChecks() == 120 && EndlessJobChecks() == 480;
  g_RunOpts.testFault = TestFault::Hang;
  const bool hangShort = StallChecks() == 8 && EndlessJobChecks() == 32;
  g_RunOpts.testFault = TestFault::Endless;
  const bool endlessShort = StallChecks() == 120 && EndlessJobChecks() == 8;
  g_RunOpts.testFault = savedFault;
  check(wrongNormal && hangShort && endlessShort,
        "stall: shortened test thresholds apply only to their matching fault kind", "");
}

void TestTimer(SelfCheckFn check) {
#ifdef PLATFORM_WINDOWS
  // Regression: Windows 11 dropped the 1 ms timer while the window was minimised.
  const bool set = KeepTimerResolution();
  PROCESS_POWER_THROTTLING_STATE state{};
  state.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
  const bool read = GetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &state, sizeof(state)) != FALSE;
  check(!set || !read || ((state.ControlMask & 0x4) && !(state.StateMask & 0x4)),
        "timer: 1 ms resolution also applies to a minimised window",
        "set " + std::to_string(set) + ", control " + std::to_string(state.ControlMask) + ", state " + std::to_string(state.StateMask));
#endif
  (void)check;
}

// Regression: Ctrl+C during the second run left a partial result, and the
// comparison with the complete first one was reported as a hardware error.
void TestReproInterrupt(SelfCheckFn check) {
  const JobContext saved = CurrentJob();
  CurrentJob() = JobContext{};
  int runs = 0, stopIn = 0;
  auto job = [&] {
    BeginJob(WL_SCALAR, 5, 20);
    if (++runs == stopIn) g_App.quit = true; // what the Ctrl+C handler does
    return RunComputeWorkload(WL_SCALAR, 5, 20);
  };
  const ReproResult whole = RunReproJob(job);
  runs = 0, stopIn = 2;
  const ReproResult second = RunReproJob(job);
  g_App.quit = false;
  runs = 0, stopIn = 1;
  const ReproResult first = RunReproJob(job);
  const int startedAfterStop = runs - 1;
  g_App.quit = false;
  CurrentJob() = saved;
  check(!whole.cut && whole.first == whole.second && second.cut && second.first == whole.first &&
            second.second != whole.first && first.cut && !startedAfterStop,
        "cli: an interrupted --repro compares nothing", "");
}

void TestCliAdditions(SelfCheckFn check) {
  auto parse = [](std::vector<std::wstring> args) {
    args.insert(args.begin(), L"ShaderStress");
    CliParseResult r = ParseCliArgs(args);
    ApplyCliDefaults(r.options);
    return r;
  };
  const auto ram = parse({L"--mode", L"ram"}), compile = parse({L"--mode", L"compile", L"--duration", L"3"}),
             cpu = parse({L"--repro", L"1", L"2", L"--cpu", L"0"});
  check(ram.errors.empty() && ram.options.mode == MODE_RAM && CliRunDurationSeconds(ram.options) == 0 &&
            compile.errors.empty() && compile.options.mode == MODE_COMPILE && cpu.errors.empty() &&
            cpu.options.reproCpu == 0 && parse({L"--repro", L"1", L"2"}).options.reproCpu == -1 &&
            DashboardIsaText(MODE_COMPILE, WL_AUTO, -1) == GetResolvedISAName(WL_SCALAR_SIM) &&
            DashboardIsaText(MODE_RAM, WL_AUTO, -1).empty() &&
            DashboardIsaText(MODE_STORAGE, WL_AUTO, -1).empty() &&
            DashboardIsaText(MODE_DECOMPRESS, WL_AUTO, -1).empty() &&
            DashboardIsaText(MODE_DYNAMIC, WL_AUTO, WL_SCALAR) == L"auto, now " + GetResolvedISAName(WL_SCALAR),
        "cli: RAM-only and compiler-only runs, --repro on a chosen CPU, dashboard ISA", "");
}
} // namespace

void RunSystemSelfTests(SelfCheckFn check) {
  TestLogEvidence(check);
  TestLeftoverFiles(check);
  TestSettingOverride(check);
  TestMemInfo(check);
  TestApicIds(check);
  TestErrorLimits(check);
  TestTimer(check);
  TestReproInterrupt(check);
  TestCliAdditions(check);
}
