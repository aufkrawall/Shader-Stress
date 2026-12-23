// SelfTestSystem.cpp - --self-test units for the surroundings of a run: kept
// logs, leftover storage files, timer resolution, temporary system settings,
// log limits and coverage notes.
#include "core/RunJournal.h"
#include "core/SettingOverride.h"
#include "engine/AuxStress.h"
#include "engine/Verification.h"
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
  WriteText(dead, "x");
  WriteText(foreign, "x");
#ifdef PLATFORM_WINDOWS
  const std::wstring alive = folder + L"ShaderStress_io_4.tmp"; // the System process
#else
  const std::wstring alive = folder + L"ShaderStress_io_1.tmp"; // init
#endif
  const bool had = Exists(alive);
  if (!had) WriteText(alive, "x");
  const int removed = RemoveLeftoverIoFiles();
  Check(removed >= 1 && !Exists(dead) && Exists(foreign) && Exists(alive),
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

void TestErrorLimits(SelfCheckFn check) {
  int lines = 0;
  for (uint64_t n = 1; n <= 1000000; ++n) lines += ErrorWorthLogging(n);
  check(ErrorWorthLogging(1) && ErrorWorthLogging(100) && !ErrorWorthLogging(101) && ErrorWorthLogging(200) &&
            ErrorWorthLogging(1000) && !ErrorWorthLogging(1100) && ErrorWorthLogging(1000000) && lines < 150,
        "errors: a flood of errors is counted, not written line by line", std::to_string(lines) + " lines per million");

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
  check(none && untested == !partly && text == std::wstring(L"Coverage incomplete: RAM ") + (partly ? L"only partly tested" : L"NOT tested") + L" (first)" &&
            g_App.errors.load() == errors,
        "coverage: a tester that cannot work is told once, with the first reason, not as an error", ToNarrow(text));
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

} // namespace

void RunSystemSelfTests(SelfCheckFn check) {
  TestLogEvidence(check);
  TestLeftoverFiles(check);
  TestSettingOverride(check);
  TestMemInfo(check);
  TestErrorLimits(check);
  TestTimer(check);
}
