// Cli.h - Command-line options, parsing and command entry points
#pragma once
#include "core/Common.h"
#include <functional>

enum class CliExitCode : int {
  Success = 0,
  TestFailed = 1,
  InvalidArguments = 2,
  EnvironmentError = 3,
  VerificationFailed = 4,
  HardwareErrors = 5,
  Crashed = 6, // Windows (Platform.cpp); 128 + signal elsewhere
  Interrupted = 130,
};

struct CliOptions {
  bool showHelp = false;
  bool showVersion = false;
  bool forceWizard = false;
  bool quiet = false;
  bool skipTerminalSpawn = false;
  bool runRequested = false;
  bool benchmarkRequested = false;
  bool verifyRequested = false;
  bool verifyResultRequested = false;
  bool reproRequested = false;
  bool hashRoundtripRequested = false;
  bool perfStatsRequested = false;
  bool selfTestRequested = false;

  bool hasMode = false;
  bool hasIsa = false;
  bool hasDuration = false;
  bool hasDwell = false;
  bool noAvx512 = false;
  bool noAvx2 = false;
  int mode = MODE_DYNAMIC;
  WorkloadType workload = WL_AUTO;
  uint64_t durationSeconds = 0;
  uint64_t powerWindowSeconds = 0; // bounded benchmark job mix, not a scored benchmark
  uint64_t benchWindowSeconds = 0; // shortened benchmark (testing): proof marked incomplete
  std::string challenge;           // leaderboard challenge token (benchmark run seed)
  uint64_t reproSeed = 0;
  int reproComplexity = 0;
  int reproCpu = -1; // --cpu: logical CPU that repeats the job, -1 = any
  std::wstring verifyHash;
  std::wstring verifyResultPath;
  RunOptions run; // --threads, --no-ram, --no-io, --ram-mb, --io-mb, --dwell
  bool hasRunTuning = false;
};

struct CliParseResult {
  CliOptions options;
  std::vector<std::wstring> errors;
};

struct CliEnvironment {
  bool stdinTty = false;
  bool stdoutTty = false;
  bool stderrTty = false;
  bool launchedFromTerminal = false;
  bool canPrompt = false;
  bool hasUsableOutput = false;
};

#ifdef PLATFORM_WINDOWS
constexpr wchar_t kProgramInvocation[] = L"ShaderStress.com";
#else
constexpr wchar_t kProgramInvocation[] = L"./shaderstress";
#endif

std::wstring ToLowerCopy(std::wstring value);
std::wstring GetRuntimeOsName();

CliParseResult ParseCliArgs(const std::vector<std::wstring> &args);
void ApplyCliDefaults(CliOptions &options);
uint64_t CliRunDurationSeconds(const CliOptions &options);
void PrintCliHelp();
void PrintCliVersion();
bool RunCliWizard(CliOptions &options);
// ISA menu of the wizard for a mode, in menu order: every --isa value that the
// mode accepts. Pure (unit tested).
struct WizardIsa {
  WorkloadType workload;
  const char *label;
};
std::vector<WizardIsa> WizardIsaChoices(int mode);
// ISA label for the live CLI dashboard (empty for non-compute modes). Pure (unit tested).
std::wstring DashboardIsaText(int mode, int selectedWorkload, int patternWorkload);

// Two executions of one job (--repro). `cut`: one of them was stopped, so its
// partial result says nothing about the hardware.
struct ReproResult {
  uint64_t first = 0, second = 0;
  bool cut = false;
};
// `job` begins and runs the job on this thread.
ReproResult RunReproJob(const std::function<uint64_t()> &job);

// Dispatches a parsed command line (wizard, run, repro, verify, ...).
int RunCliCommand(CliOptions options, const CliEnvironment &environment, bool implicitWizard);
// Shared runtime bring-up for CLI and GUI.
void InitializeRuntime(bool quiet);
void CleanupWorkers();

// Interrupt state (set by Ctrl+C / signal handlers).
bool WasInterrupted();
void ResetInterrupted();
void InstallInterruptHandlers();
void RemoveInterruptHandlers();

// --verify-result <file>: recomputes a result file's sampled jobs (CliResult.cpp).
int RunVerifyResultCommand(const CliOptions &options);

// In-process unit tests (--self-test). Returns the number of failures.
int RunSelfTests();
