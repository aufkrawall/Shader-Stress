// CliArgs.cpp - Command-line parsing, help text and interactive wizard
#include "app/Cli.h"
#include "engine/AuxStress.h"
#include "engine/Scheduler.h"
#include <charconv>
#include <cwctype>
#include <limits>

std::wstring ToLowerCopy(std::wstring value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](wchar_t ch) { return (wchar_t)std::towlower(ch); });
  return value;
}

std::wstring GetRuntimeOsName() {
#ifdef PLATFORM_WINDOWS
  return L"Windows";
#elif defined(PLATFORM_LINUX)
  return L"Linux";
#else
  return L"macOS";
#endif
}

namespace {
std::optional<uint64_t> ParseUint64(const std::wstring &text) {
  if (text.empty())
    return std::nullopt;
  const std::string narrow = ToNarrow(text);
  uint64_t result = 0;
  auto [ptr, ec] = std::from_chars(narrow.data(), narrow.data() + narrow.size(), result, 10);
  if (ec != std::errc() || ptr != narrow.data() + narrow.size())
    return std::nullopt;
  return result;
}

std::optional<int> ParsePositiveInt(const std::wstring &text) {
  if (text.empty())
    return std::nullopt;
  const std::string narrow = ToNarrow(text);
  long long parsed = 0;
  auto [ptr, ec] = std::from_chars(narrow.data(), narrow.data() + narrow.size(), parsed, 10);
  if (ec != std::errc() || ptr != narrow.data() + narrow.size() || parsed <= 0 ||
      parsed > std::numeric_limits<int>::max())
    return std::nullopt;
  return static_cast<int>(parsed);
}

std::optional<int> ParseModeValue(const std::wstring &text) {
  const std::wstring lowered = ToLowerCopy(text);
  if (lowered == L"dynamic") return MODE_DYNAMIC;
  if (lowered == L"steady") return MODE_STEADY;
  if (lowered == L"decompress") return MODE_DECOMPRESS;
  if (lowered == L"compile") return MODE_COMPILE;
  if (lowered == L"ram") return MODE_RAM;
  if (lowered == L"storage") return MODE_STORAGE;
  if (lowered == L"benchmark") return MODE_BENCHMARK;
  if (lowered == L"corecycle" || lowered == L"core-cycle" || lowered == L"cycle")
    return MODE_CORE_CYCLE;
  return std::nullopt;
}

std::optional<WorkloadType> ParseIsaValue(const std::wstring &text) {
  const std::wstring lowered = ToLowerCopy(text);
  if (lowered == L"auto") return WL_AUTO;
  if (lowered == L"avx512" || lowered == L"avx-512") return WL_AVX512;
  if (lowered == L"simd-mix") return WL_SIMD_MIX;
  if (lowered == L"avx2" || lowered == L"avx-2") return WL_AVX2;
  if (lowered == L"scalar" || lowered == L"scalar-synthetic" ||
      lowered == L"scalar_synthetic" || lowered == L"sse2" || lowered == L"neon")
    return WL_SCALAR;
  if (lowered == L"scalar-sim" || lowered == L"scalar_sim" ||
      lowered == L"scalar-realistic" || lowered == L"realistic")
    return WL_SCALAR_SIM;
  return std::nullopt;
}

void AddError(std::vector<std::wstring> &errors, const std::wstring &msg) {
  errors.push_back(msg);
}

// Parses "<flag> <positive int>" into `out`; returns false (and records an
// error) when the value is missing or invalid.
constexpr size_t kMaxChallengeChars = 512;

bool TakePositiveInt(const std::vector<std::wstring> &args, size_t &i, const wchar_t *flag,
                     int minValue, int maxValue, int &out,
                     std::vector<std::wstring> &errors) {
  if (i + 1 >= args.size()) {
    AddError(errors, std::wstring(L"Missing value for ") + flag + L".");
    return false;
  }
  auto v = ParsePositiveInt(args[++i]);
  if (!v || *v < minValue || *v > maxValue) {
    AddError(errors, std::wstring(flag) + L" requires an integer between " +
                         std::to_wstring(minValue) + L" and " + std::to_wstring(maxValue) + L".");
    return false;
  }
  out = *v;
  return true;
}
} // namespace

void PrintCliVersion() { std::cout << "ShaderStress " << ToNarrow(APP_VERSION) << '\n'; }

void PrintCliHelp() {
  const std::string inv = ToNarrow(kProgramInvocation);
  PrintCliVersion();
  std::cout << "\nUsage:\n"
            << "  " << inv << "\n"
            << "  " << inv << " --wizard [options]\n"
            << "  " << inv << " --mode <dynamic|steady|benchmark|corecycle> [options]\n"
            << "  " << inv << " --benchmark\n"
            << "  " << inv << " --verify <hash>\n"
            << "  " << inv << " --repro <seed> <complexity> [options]\n";
  std::cout << "\nLaunch behavior:\n";
#ifdef PLATFORM_WINDOWS
  std::cout << "  - No arguments from Explorer or a shortcut open the GUI.\n"
            << "  - Use ShaderStress.com from a terminal to open the interactive CLI wizard.\n"
            << "  - Use ShaderStress.com for explicit Windows CLI commands.\n";
#else
  std::cout << "  - No arguments open the interactive CLI wizard.\n"
            << "  - If launched without a terminal and the wizard is needed,\n"
            << "    ShaderStress will try to spawn one unless --force-no-spawn is used.\n";
#endif
  std::cout
      << "\nModes:\n"
      << "  dynamic     " << DYNAMIC_PHASES << " rotating load patterns: full load, transients, square waves,\n"
      << "              ramps, RAM/IO mixes and a single-core boost sweep (default).\n"
      << "  steady      Constant full load: compute + decompression + RAM + I/O testers.\n"
      << "  decompress  Verified decompression on all selected workers (default 15 s).\n"
      << "  storage     Only the storage test, on all selected workers: reads compressed\n"
      << "              data from the drive, unpacks and checks it (default 15 s).\n"
      << "  ram         Only the RAM tester, on all selected workers.\n"
      << "  compile     Only the compiler simulation, on all selected workers.\n"
      << "  benchmark   Fixed 180 s throughput run with a shareable result hash.\n"
      << "  corecycle   One compute thread per physical core in turn (max single-core\n"
      << "              boost); finds per-core instability such as unstable undervolts.\n"
      << "\nCommands and options:\n"
      << "  --wizard                 Force the interactive CLI wizard.\n"
      << "  --mode <name>            Run without prompts (see Modes).\n"
      << "  --isa <name>             auto, avx512, avx2, scalar (SSE2/NEON), scalar-sim,\n"
      << "                           simd-mix (float32 + integer SIMD, AVX2 CPUs; no benchmark).\n"
      << "  --duration <sec>         Stop after N seconds (--mode storage: of checking; the test files are written first).\n"
      << "  --max-duration <sec>     Alias of --duration.\n"
      << "  --power-window <sec>     Benchmark job mix for 1-23 s, compute only; no score/hash.\n"
      << "  --benchmark              Shortcut for --mode benchmark (180 s, defaults to scalar-sim).\n"
      << "  --challenge <token>      Benchmark: derive the job stream from a leaderboard challenge.\n"
      << "  --bench-window <sec>     Benchmark: score only 1-180 s (testing; result is incomplete).\n"
      << "  --stop-on-error          End the run at the first error (exit 5); the results show when\n"
      << "                           and under which load it was found.\n"
      << "  --stop-on-whea           Windows: also end the run (exit 5) when Windows reports a CPU or\n"
      << "                           memory error, corrected or not.\n"
      << "  --threads <n>            Use at most N worker threads (fastest cores first).\n"
      << "  --phase <n>              Dynamic mode: repeat only phase N (numbers as in the log).\n"
      << "  --dwell <sec>            Core-cycle time per core (default 60).\n"
      << "  --no-ram                 Never run the RAM tester.\n"
      << "  --no-io                  Never run the storage tester (no temp file writes).\n"
      << "  --no-decompress          Use compute workers instead of decompression workers.\n"
      << "  --decomp-seed <n>        First decompression corpus seed (decompress mode).\n"
      << "  --decomp-core <n>        Run one decode worker on physical core N (1-based rank).\n"
      << "  --ram-mb <n>             RAM tester size (default 70% of free RAM; dynamic: max 16 GiB).\n"
      << "  --io-mb <n>              Storage tester file size (default 512).\n"
      << "  --io-path <dir>          Storage tester folder (default: temp folder): the drive tested.\n"
      << "  --io-readonly            Skip rewrites after creating the storage test file.\n"
      << "  --io-depth <n>           Storage I/O queue depth (1-64, default 16).\n"
      << "  --verify <hash>          Decode and validate a benchmark hash.\n"
      << "  --verify-result <file>   Check a result file's work proof by recomputing its sampled\n"
      << "                           jobs (seconds; --threads N to parallelize).\n"
      << "  --repro <seed> <complexity>\n"
      << "                           Run one job twice and compare (exit 5 on mismatch).\n"
      << "  --cpu <n>                With --repro: run it on logical CPU n, as named in the log.\n"
      << "  --self-test              Run the built-in unit tests (fast, no stress).\n"
      << "  --test-fault <kind>      Internal: inject a crash, hang, endless job or wrong result, or\n"
      << "                           hide the hardware error log (nolog).\n"
      << "  --hash-roundtrip         Internal: verify hash encode/decode roundtrip.\n"
      << "  --perf-stats             Single-thread cost and health of every kernel.\n"
      << "  --no-avx512              Disable AVX-512 use.\n"
      << "  --no-avx2                Disable AVX2 use.\n"
      << "  --quiet                  Suppress the live dashboard and startup banner.\n"
      << "  --version                Print version and exit.\n"
      << "  --help                   Print this help text and exit.\n";
#if !defined(PLATFORM_WINDOWS)
  std::cout << "  --force-no-spawn         Do not auto-spawn a terminal for the wizard.\n";
#endif
  std::cout << "\nExit codes:\n"
            << "  0   Success, no errors detected\n"
            << "  1   Self-test failed\n"
            << "  2   Invalid arguments\n"
            << "  3   Environment/setup problem; also: RAM or storage was to be tested but could not be\n"
            << "  4   Hash or result verification failed\n"
            << "  5   Hardware errors detected (wrong CPU, RAM or I/O data, or a stalled worker)\n"
            << "  6   Crashed; report in Crash_* (Windows; other systems: 128 + signal)\n"
            << "  130 Interrupted by Ctrl+C or a termination signal, no errors until then\n";
  std::cout << "\nExamples:\n"
            << "  " << inv << " --wizard\n"
            << "  " << inv << " --mode steady --isa avx2 --duration 600\n"
            << "  " << inv << " --mode corecycle --isa scalar --dwell 120\n"
            << "  " << inv << " --benchmark\n"
            << "  " << inv << " --repro 12345 1000 --isa scalar\n";
}

CliParseResult ParseCliArgs(const std::vector<std::wstring> &args) {
  CliParseResult result;
  CliOptions &o = result.options;
  bool sawLegacyCliFlag = false;

  for (size_t i = 1; i < args.size(); ++i) {
    const std::wstring lowered = ToLowerCopy(args[i]);

    if (lowered == L"--help" || lowered == L"-h") { o.showHelp = true; continue; }
    if (lowered == L"--version") { o.showVersion = true; continue; }
    if (lowered == L"--wizard") { o.forceWizard = true; continue; }
    if (lowered == L"--quiet") { o.quiet = true; continue; }
    if (lowered == L"--cli" || lowered == L"--cli-internal") { sawLegacyCliFlag = true; continue; }
    if (lowered == L"--force-no-spawn") { o.skipTerminalSpawn = true; continue; }
    if (lowered == L"--no-avx512") { o.noAvx512 = true; continue; }
    if (lowered == L"--no-avx2") { o.noAvx2 = true; continue; }
    if (lowered == L"--no-ram") { o.run.noRam = true; o.hasRunTuning = true; continue; }
    if (lowered == L"--no-io") { o.run.noIo = true; o.hasRunTuning = true; continue; }
    if (lowered == L"--io-readonly") { o.run.ioReadOnly = true; o.hasRunTuning = true; continue; }
    if (lowered == L"--no-decompress") { o.run.noDecomp = true; o.hasRunTuning = true; continue; }
    if (lowered == L"--stop-on-error") { o.run.stopOnError = true; o.hasRunTuning = true; continue; }
    if (lowered == L"--stop-on-whea") {
      o.run.stopOnWhea = true;
      o.hasRunTuning = true;
#ifndef PLATFORM_WINDOWS
      AddError(result.errors, L"--stop-on-whea needs the Windows hardware error log.");
#endif
      continue;
    }
    if (lowered == L"--cpu") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --cpu.");
        break;
      }
      const auto cpu = ParseUint64(args[++i]);
      if (cpu && *cpu < 65536) o.reproCpu = (int)*cpu;
      else AddError(result.errors, L"--cpu requires the number of a logical CPU.");
      continue;
    }
    if (lowered == L"--test-fault") {
      const std::wstring kind = i + 1 < args.size() ? ToLowerCopy(args[++i]) : std::wstring();
      o.run.testFault = kind == L"crash"  ? TestFault::Crash
                        : kind == L"hang"  ? TestFault::Hang
                        : kind == L"endless" ? TestFault::Endless
                        : kind == L"wrong" ? TestFault::WrongResult
                        : kind == L"nolog" ? TestFault::NoEventLog
                                           : TestFault::None;
      if (o.run.testFault == TestFault::None)
        AddError(result.errors, L"--test-fault requires crash, hang, endless, wrong or nolog.");
      o.hasRunTuning = true;
      continue;
    }
    if (lowered == L"--hash-roundtrip") { o.hashRoundtripRequested = true; continue; }
    if (lowered == L"--self-test") { o.selfTestRequested = true; continue; }
    if (lowered == L"--perf-stats") { o.perfStatsRequested = true; o.runRequested = true; continue; }
    if (lowered == L"--mode") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --mode.");
        break;
      }
      auto parsedMode = ParseModeValue(args[++i]);
      if (!parsedMode) {
        AddError(result.errors,
                 L"Invalid value for --mode. Use dynamic, steady, decompress, storage, ram, compile, benchmark, "
                 L"or corecycle.");
        continue;
      }
      o.mode = *parsedMode;
      o.hasMode = true;
      o.runRequested = true;
      continue;
    }
    if (lowered == L"--decomp-seed") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --decomp-seed.");
        break;
      }
      o.run.decompSeed = ParseUint64(args[++i]);
      if (!o.run.decompSeed) AddError(result.errors, L"--decomp-seed requires an unsigned integer.");
      o.hasRunTuning = true;
      continue;
    }
    if (lowered == L"--isa") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --isa.");
        break;
      }
      auto parsedIsa = ParseIsaValue(args[++i]);
      if (!parsedIsa) {
        AddError(result.errors,
                 L"Invalid value for --isa. Use auto, avx512, avx2, scalar, scalar-sim, or simd-mix.");
        continue;
      }
      o.workload = *parsedIsa;
      o.hasIsa = true;
      continue;
    }
    if (lowered == L"--decomp-core") {
      if (TakePositiveInt(args, i, L"--decomp-core", 1, 4096, o.run.decompCore, result.errors))
        o.hasRunTuning = true;
      continue;
    }
    if (lowered == L"--io-depth") {
      if (TakePositiveInt(args, i, L"--io-depth", 1, 64, o.run.ioDepth, result.errors))
        o.hasRunTuning = true;
      continue;
    }
    if (lowered == L"--duration" || lowered == L"--max-duration") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for " + lowered + L".");
        break;
      }
      auto parsed = ParseUint64(args[++i]);
      if (!parsed || *parsed == 0) {
        AddError(result.errors, lowered + L" requires a positive integer number of seconds.");
        continue;
      }
      o.durationSeconds = *parsed;
      o.hasDuration = true;
      o.runRequested = true;
      continue;
    }
    if (lowered == L"--power-window") {
      int v = 0;
      if (TakePositiveInt(args, i, L"--power-window", 1, 23, v, result.errors)) {
        o.powerWindowSeconds = (uint64_t)v;
        o.runRequested = true;
      }
      continue;
    }
    if (lowered == L"--verify-result") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --verify-result.");
        break;
      }
      o.verifyResultPath = args[++i];
      o.verifyResultRequested = true;
      continue;
    }
    if (lowered == L"--bench-window") {
      int v = 0;
      if (TakePositiveInt(args, i, L"--bench-window", 1, BENCHMARK_DURATION_SEC, v,
                          result.errors)) {
        o.benchWindowSeconds = (uint64_t)v;
        o.runRequested = true;
      }
      continue;
    }
    if (lowered == L"--challenge") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --challenge.");
        break;
      }
      const std::wstring &token = args[++i];
      bool printable = !token.empty() && token.size() <= kMaxChallengeChars;
      for (wchar_t c : token) printable = printable && c > 0x20 && c < 0x7F;
      if (!printable) {
        AddError(result.errors, L"--challenge requires 1-" + std::to_wstring(kMaxChallengeChars) +
                                    L" printable ASCII characters without spaces.");
        continue;
      }
      o.challenge = ToNarrow(token);
      continue;
    }
    if (lowered == L"--threads") {
      int v = 0;
      if (TakePositiveInt(args, i, L"--threads", 1, 4096, v, result.errors)) {
        o.run.threadLimit = v;
        o.hasRunTuning = true;
      }
      continue;
    }
    if (lowered == L"--phase") {
      if (TakePositiveInt(args, i, L"--phase", 1, DYNAMIC_PHASES, o.run.dynamicPhase, result.errors))
        o.hasRunTuning = true;
      continue;
    }
    if (lowered == L"--dwell") {
      int v = 0;
      if (TakePositiveInt(args, i, L"--dwell", 1, 86400, v, result.errors)) {
        o.run.coreCycleDwellSec = v;
        o.hasDwell = true;
        o.hasRunTuning = true;
      }
      continue;
    }
    if (lowered == L"--ram-mb") {
      int v = 0;
      if (TakePositiveInt(args, i, L"--ram-mb", 16, 16 * 1024 * 1024, v, result.errors)) {
        o.run.ramBytes = (uint64_t)v << 20;
        o.hasRunTuning = true;
      }
      continue;
    }
    if (lowered == L"--io-path") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --io-path.");
        break;
      }
      const std::wstring dir = args[++i];
      if (IsUsableIoDirectory(dir)) {
        o.run.ioDir = dir;
        o.hasRunTuning = true;
      } else {
        AddError(result.errors, L"--io-path is not an existing, writable directory: " + dir);
      }
      continue;
    }
    if (lowered == L"--io-mb") {
      int v = 0;
      if (TakePositiveInt(args, i, L"--io-mb", 16, 1024 * 1024, v, result.errors)) {
        o.run.ioBytes = (uint64_t)v << 20;
        o.hasRunTuning = true;
      }
      continue;
    }
    if (lowered == L"--benchmark") {
      o.benchmarkRequested = true;
      o.mode = MODE_BENCHMARK;
      o.hasMode = true;
      o.runRequested = true;
      continue;
    }
    if (lowered == L"--verify") {
      if (i + 1 >= args.size()) {
        AddError(result.errors, L"Missing value for --verify.");
        break;
      }
      o.verifyRequested = true;
      o.verifyHash = args[++i];
      continue;
    }
    if (lowered == L"--repro") {
      if (i + 2 >= args.size()) {
        AddError(result.errors, L"--repro requires both <seed> and <complexity>.");
        break;
      }
      auto seed = ParseUint64(args[++i]);
      auto complexity = ParsePositiveInt(args[++i]);
      if (!seed || !complexity || *complexity > MAX_JOB_COMPLEXITY) {
        AddError(result.errors, L"--repro requires an unsigned 64-bit seed and a complexity "
                                L"between 1 and " + std::to_wstring(MAX_JOB_COMPLEXITY) + L".");
        continue;
      }
      o.reproRequested = true;
      o.reproSeed = *seed;
      o.reproComplexity = *complexity;
      continue;
    }

    AddError(result.errors, L"Unknown option: " + args[i]);
  }

  if (sawLegacyCliFlag && !o.runRequested && !o.verifyRequested && !o.reproRequested)
    o.forceWizard = true;

  if (o.showHelp || o.showVersion)
    return result;

  if (o.powerWindowSeconds &&
      (!o.hasMode || o.mode != MODE_BENCHMARK || o.hasDuration || o.forceWizard ||
       o.hasDwell || o.selfTestRequested || o.perfStatsRequested || o.hashRoundtripRequested ||
       o.reproRequested || o.verifyRequested)) {
    AddError(result.errors, L"--power-window requires --mode benchmark and cannot be combined "
                            L"with duration, wizard or diagnostic commands.");
  }
  if ((o.benchWindowSeconds || !o.challenge.empty()) &&
      (!o.hasMode || o.mode != MODE_BENCHMARK || o.powerWindowSeconds || o.forceWizard)) {
    AddError(result.errors, L"--challenge and --bench-window require --mode benchmark and cannot "
                            L"be combined with --power-window or --wizard.");
  }
  if (o.verifyResultRequested &&
      (o.verifyRequested || o.reproRequested || o.forceWizard || o.runRequested || o.hasMode ||
       o.hasIsa || o.selfTestRequested || o.hashRoundtripRequested || o.noAvx512 || o.noAvx2 ||
       o.run.noRam || o.run.noIo || o.run.noDecomp || o.run.ramBytes || o.run.ioReadOnly || o.run.ioDepth ||
       !o.run.ioDir.empty() || o.run.stopOnError || o.run.stopOnWhea || o.run.dynamicPhase || o.run.testFault != TestFault::None)) {
    AddError(result.errors, L"--verify-result only combines with --threads and --quiet.");
  }
  if (o.reproCpu >= 0 && !o.reproRequested) AddError(result.errors, L"--cpu requires --repro.");
  if (o.verifyRequested && o.reproRequested)
    AddError(result.errors, L"--verify and --repro cannot be combined.");

  if (o.verifyRequested && (o.forceWizard || o.runRequested || o.hasMode || o.hasDuration ||
                            o.hasIsa || o.noAvx512 || o.noAvx2 || o.hasRunTuning)) {
    AddError(result.errors, L"--verify cannot be combined with run, wizard, or ISA options.");
  }

  if (o.reproRequested && (o.forceWizard || o.benchmarkRequested || o.hasDuration ||
                           (o.hasMode && o.mode == MODE_BENCHMARK))) {
    AddError(result.errors,
             L"--repro cannot be combined with --wizard, --benchmark, or duration options.");
  }
  if (o.reproRequested && o.hasRunTuning)
    AddError(result.errors, L"--repro cannot be combined with --threads, --dwell, --no-ram, "
                            L"--no-io, --no-decompress, --ram-mb, --io-mb, --io-path or "
                            L"--io-readonly, --io-depth or decompression options.");

  if (o.benchmarkRequested && o.hasMode && o.mode != MODE_BENCHMARK)
    AddError(result.errors, L"--benchmark cannot be combined with another --mode.");

  if (o.hasMode && o.mode == MODE_BENCHMARK && o.hasDuration &&
      o.durationSeconds != BENCHMARK_DURATION_SEC) {
    AddError(result.errors,
             L"Benchmark mode always runs for 180 seconds. Remove --duration or set it to 180.");
  }
  if (o.mode == MODE_BENCHMARK && o.hasMode && o.workload == WL_SIMD_MIX)
    AddError(result.errors, L"--isa simd-mix is a stability load and has no benchmark score.");
  if (o.hasDwell && !(o.hasMode && o.mode == MODE_CORE_CYCLE) && !o.forceWizard)
    AddError(result.errors, L"--dwell only applies to --mode corecycle.");
  if (o.run.dynamicPhase && (!o.hasMode || o.mode != MODE_DYNAMIC))
    AddError(result.errors, L"--phase requires --mode dynamic.");
  if (o.run.decompSeed && (!o.hasMode || o.mode != MODE_DECOMPRESS))
    AddError(result.errors, L"--decomp-seed requires --mode decompress.");
  if (o.run.decompCore && (!o.hasMode || o.mode != MODE_DECOMPRESS))
    AddError(result.errors, L"--decomp-core requires --mode decompress.");
  if (o.hasMode && o.mode == MODE_DECOMPRESS &&
      (o.forceWizard || o.reproRequested || o.hasIsa || o.run.noDecomp || o.selfTestRequested ||
       o.hashRoundtripRequested || o.perfStatsRequested))
    AddError(result.errors, L"--mode decompress cannot be combined with wizard, replay, "
                            L"compute ISA, or other diagnostic options.");
  if (o.hasMode && o.mode == MODE_STORAGE && (o.forceWizard || o.reproRequested || o.hasIsa || o.run.noIo))
    AddError(result.errors, L"--mode storage cannot be combined with wizard, replay, compute ISA, or --no-io.");
  if (o.hasMode && (o.mode == MODE_RAM || o.mode == MODE_COMPILE) &&
      (o.forceWizard || o.reproRequested || o.hasIsa || (o.mode == MODE_RAM && o.run.noRam)))
    AddError(result.errors, L"--mode ram and compile cannot be combined with wizard, replay, compute ISA, or "
                            L"--no-ram (ram).");

  const bool hasPrimaryAction = o.forceWizard || o.verifyRequested || o.verifyResultRequested ||
                                o.reproRequested ||
                                o.runRequested || o.selfTestRequested ||
                                o.hashRoundtripRequested;
  const bool hasOnlyModifiers =
      !hasPrimaryAction && (o.hasIsa || o.noAvx512 || o.noAvx2 || o.skipTerminalSpawn ||
                            o.quiet || o.hasRunTuning || sawLegacyCliFlag);
  if (hasOnlyModifiers) {
    AddError(result.errors, L"Modifiers require an explicit action. Use --wizard, --mode, "
                            L"--duration, --benchmark, --verify, or --repro.");
  }
  return result;
}

void ApplyCliDefaults(CliOptions &options) {
  if (options.showHelp || options.showVersion || options.verifyRequested ||
      options.verifyResultRequested || options.reproRequested)
    return;
  if (!options.hasMode)
    options.mode = MODE_DYNAMIC;
  if (options.mode == MODE_BENCHMARK && !options.hasIsa) {
    options.workload = WL_SCALAR_SIM;
    options.hasIsa = true;
  } else if (!options.hasIsa) {
    options.workload = WL_AUTO;
  }
  if (options.powerWindowSeconds) {
    options.run.noDecomp = true;
    options.run.noRam = true;
    options.run.noIo = true;
    options.run.powerWindow = true;
  }
}

uint64_t CliRunDurationSeconds(const CliOptions &options) {
  if (options.powerWindowSeconds)
    return options.powerWindowSeconds;
  if (options.mode == MODE_BENCHMARK)
    return options.benchWindowSeconds ? options.benchWindowSeconds : BENCHMARK_DURATION_SEC;
  if ((options.mode == MODE_DECOMPRESS || options.mode == MODE_STORAGE) && !options.hasDuration) return 15;
  return options.hasDuration ? options.durationSeconds : 0;
}

namespace {
std::optional<std::string> ReadInteractiveLine() {
  std::string line;
  if (!std::getline(std::cin, line))
    return std::nullopt;
  return line;
}

std::optional<int> AskWizardChoice(const char *prompt, int def, int min, int max) {
  while (true) {
    std::cout << prompt << " [" << def << "]: ";
    auto line = ReadInteractiveLine();
    if (!line) return std::nullopt;
    if (line->empty()) return def;
    int value = 0;
    auto [ptr, ec] = std::from_chars(line->data(), line->data() + line->size(), value, 10);
    if (ec == std::errc() && ptr == line->data() + line->size() && value >= min && value <= max)
      return value;
    std::cout << "Please enter a number between " << min << " and " << max << "." << std::endl;
  }
}

std::optional<std::wstring> AskWizardText(const char *prompt) {
  while (true) {
    std::cout << prompt;
    auto line = ReadInteractiveLine();
    if (!line) return std::nullopt;
    if (!line->empty()) return ToWide(*line);
    std::cout << "Input cannot be empty." << std::endl;
  }
}
} // namespace

std::vector<WizardIsa> WizardIsaChoices(int mode) {
  std::vector<WizardIsa> choices = {{WL_AUTO, "Auto"},
                                    {WL_AVX512, "AVX-512"},
                                    {WL_AVX2, "AVX2"},
                                    {WL_SCALAR, "SSE2/NEON (synthetic)"},
                                    {WL_SCALAR_SIM, "Scalar (realistic)"}};
  if (mode != MODE_BENCHMARK) // a stability load without a score
    choices.push_back({WL_SIMD_MIX, "Mixed SIMD (float32 + integer, AVX2 CPUs)"});
  return choices;
}

bool RunCliWizard(CliOptions &options) {
  // Menu order: 1 Dynamic, 2 Steady, 3 Benchmark, 4 Core cycle, 5 Verify.
  static const int kModeForChoice[] = {0, MODE_DYNAMIC, MODE_STEADY, MODE_BENCHMARK,
                                       MODE_CORE_CYCLE};
  int defaultModeChoice = 1;
  for (int c = 1; c <= 4; ++c)
    if (kModeForChoice[c] == options.mode) defaultModeChoice = c;

  std::cout << "\nSelect Mode:\n"
            << "1. Dynamic (rotating load patterns)\n"
            << "2. Steady (constant full load + RAM/IO)\n"
            << "3. Benchmark (180 s)\n"
            << "4. Core Cycle (one core at a time)\n"
            << "5. Verify Hash\n";
  auto modeChoice = AskWizardChoice("Mode", defaultModeChoice, 1, 5);
  if (!modeChoice) return false;

  if (*modeChoice == 5) {
    auto hash = AskWizardText("Enter hash (SS4-... or legacy SS3-...): ");
    if (!hash) return false;
    options.verifyRequested = true;
    options.verifyHash = *hash;
    options.runRequested = false;
    return true;
  }

  options.hasMode = true;
  options.mode = kModeForChoice[*modeChoice];
  options.runRequested = true;

  const std::vector<WizardIsa> isas = WizardIsaChoices(options.mode);
  WorkloadType defaultIsa = options.workload;
  if (options.mode == MODE_BENCHMARK && (!options.hasIsa || defaultIsa == WL_SIMD_MIX)) defaultIsa = WL_SCALAR_SIM;
  int defaultIsaChoice = 1;
  std::cout << "\nSelect ISA:\n";
  for (size_t i = 0; i < isas.size(); ++i) {
    std::cout << i + 1 << ". " << isas[i].label << '\n';
    if (isas[i].workload == defaultIsa) defaultIsaChoice = (int)i + 1;
  }
  if (options.mode == MODE_BENCHMARK && !options.hasIsa)
    std::cout << "Benchmark default is Scalar (realistic) for comparable hashes.\n";
  auto isaChoice = AskWizardChoice("ISA", defaultIsaChoice, 1, (int)isas.size());
  if (!isaChoice) return false;
  options.workload = isas[(size_t)*isaChoice - 1].workload;
  options.hasIsa = true;
  return true;
}
