// Watchdog.cpp - Rate accounting, benchmark minutes/hash, duration limit and
// periodic health/verification logging.
#include "core/RunJournal.h"
#include "core/Topology.h"
#include "core/WheaMonitor.h"
#include "engine/AuxStress.h"
#include "engine/BenchProof.h"
#include "engine/RateMeter.h"
#include "engine/RelayCheck.h"
#include "engine/Scheduler.h"
#include "engine/StallDetector.h"
#include "engine/StoragePrep.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
using namespace std::chrono_literals;

static void LogVerifySummary() {
  VerifyStats v = GetVerifyStats();
  AuxStatus a = GetAuxStatus();
  std::wstring s = L"Health: errors " + std::to_wstring(g_App.errors.load()) + L" (CPU " +
                   std::to_wstring(v.cpuErrors) + L", RAM " + std::to_wstring(v.ramErrors) +
                   L", I/O " + std::to_wstring(v.ioErrors) + L") | pairs ok " +
                   std::to_wstring(v.pairsMatched) + L", mismatched " +
                   std::to_wstring(v.pairsMismatched) + L", unpaired " +
                   std::to_wstring(v.unpaired) + L", pending " +
                   std::to_wstring(v.pairsPending) +
                   (v.pairsEvicted ? L" (evicted " + std::to_wstring(v.pairsEvicted) + L")"
                                   : std::wstring()) +
                   L", aborted jobs " +
                   std::to_wstring(v.computeAborted) + L" | pair placement same-core " +
                   std::to_wstring(v.pairsSameCore) + L", cross-core " +
                   std::to_wstring(v.pairsCrossCore) + L" | single-core jobs repeated on another core " +
                   std::to_wstring(v.relayChecks) + L" (mismatched " +
                   std::to_wstring(v.relayMismatches) + L") | core handoffs " +
                   std::to_wstring(v.handoffs) + L" (" + FmtBytes(v.handoffBytes) + L", jobs repeated " +
                   std::to_wstring(v.handoffJobs) + L") | golden " +
                   std::to_wstring(v.goldenChecks) + L" | decomp passes " +
                   std::to_wstring(v.decompPasses) + L" (fixed corpus checks " +
                   std::to_wstring(v.decompGoldenChecks) + L") | RAM verified " +
                   FmtBytes(v.ramBytesVerified) + L" (" + std::to_wstring(a.ramPasses) +
                   L" passes) | I/O verified " + FmtBytes(v.ioBytesVerified);
  std::wstring cpus = FormatErrorCpus(8);
  if (!cpus.empty()) s += L" | error CPUs: " + cpus;
  const std::wstring whea = FormatWheaCounts();
  if (!whea.empty()) s += L" | hardware errors reported by Windows: " + whea;
  g_App.Log(s);
}

// Reports workers whose job stopped polling (StallDetector.h).
static void CheckStalledWorkers(StallDetector &stalls) {
  const WorkAssignment a = WorkAssignment::Unpack(g_App.assignment.load());
  for (size_t i = 0; i < g_Workers.size(); ++i) {
    const Worker &w = *g_Workers[i];
    const WorkerRole role = RoleOf((int)i, a);
    // RAM and I/O workers may wait for the system (page locking, the drive),
    // handoff members for a packet.
    const bool expected = !a.paused && (role == WorkerRole::Compute || role == WorkerRole::Decompress);
    const StallEvent e = stalls.Observe(i, expected, w.beats.load(std::memory_order_relaxed),
                                        w.jobs.load(std::memory_order_relaxed));
    if (e == StallEvent::None) continue;
    const std::wstring who = L"worker " + std::to_wstring(i) + L" on " + DescribeLp(w.lp.load());
    if (e == StallEvent::Stalled)
      ReportHardwareError(ErrorSource::Cpu, w.lp.load(),
                          who + L" made no progress for " + std::to_wstring(StallChecks() / 4) + L" s in " +
                              DescribeWorkerJob(w) +
                              L": a job that never ends points to corrupted data or a faulty core",
                          true);
    else if (e == StallEvent::Endless)
      ReportHardwareError(ErrorSource::Cpu, w.lp.load(),
                          who + L" has been in one job for " + std::to_wstring(EndlessJobChecks() / 4) + L" s: " +
                              DescribeWorkerJob(w) +
                              L". The largest jobs take about a second: corrupted data or a faulty core",
                          true);
    else
      g_App.Log(L"Stalled " + who + L" continued");
  }
}

// Cuts the work proof and writes the result file for the scored window.
static BenchResultSummary CutBenchProof(const BenchPowerStats &power, uint64_t generation,
                                        double durationSec, bool complete) {
  BenchRunInfo info;
  info.generation = generation;
  info.durationSec = durationSec;
  info.complete = complete;
  for (int i = 0; i < 3; ++i) info.minuteRates[i] = g_App.benchRates[i];
  info.errors = g_App.errors.load();
  info.threads = (uint32_t)std::max(0, g_App.activeCompilers.load());
  info.power = power;
  return FinishBenchProof(info);
}

static void FinishBenchmark(const BenchPowerStats &power, uint64_t generation) {
  uint64_t r0 = g_App.benchRates[0], r1 = g_App.benchRates[1], r2 = g_App.benchRates[2];
  if (r0 >= r1 && r0 >= r2) g_App.benchWinner = 0;
  else if (r1 >= r0 && r1 >= r2) g_App.benchWinner = 1;
  else g_App.benchWinner = 2;

  // The proof cut sets the final SS4 hash (online score + power).
  const BenchResultSummary proof = CutBenchProof(power, generation, BENCHMARK_DURATION_SEC, true);
  const std::wstring finalHash = proof.hash;

  std::wstringstream report;
  report << L"\n========================================\n";
  report << L"Shader Stress " << APP_VERSION << L" Benchmark Result\n";
#ifdef PLATFORM_WINDOWS
  report << L"OS: Windows | Arch: " << GetArchName() << L"\n";
#elif defined(PLATFORM_LINUX)
  report << L"OS: Linux | Arch: " << GetArchName() << L"\n";
#elif defined(PLATFORM_MACOS)
  report << L"OS: macOS | Arch: " << GetArchName() << L"\n";
#endif
  report << L"CPU: " << g_Cpu.brand << L"\n";
  report << L"Workload: " << GetResolvedISAName(g_App.selectedWorkload.load()) << L"\n";
  report << L"----------------------------------------\n";
  report << L"Minute 1: " << FmtNum(r0) << L" Jobs/s\n";
  report << L"Minute 2: " << FmtNum(r1) << L" Jobs/s\n";
  report << L"Minute 3: " << FmtNum(r2) << L" Jobs/s\n";
  report << L"Online score: " << FmtFixed(proof.onlineScore, 2) << L" Jobs/s (180 s average, "
         << proof.jobs << L" verifiable jobs)\n";
  if (proof.avgWatts > 0) {
    report << L"Avg CPU Power: " << FmtFixed(proof.avgWatts, 1) << L" W (" << power.samples
           << L" samples)\n";
    report << L"Efficiency: " << FmtFixed(proof.onlineScore / proof.avgWatts, 3)
           << L" Jobs/s per W\n";
  } else {
    report << L"Avg CPU Power: n/a (needs admin rights and the power sensor)\n";
  }
  report << L"Errors: " << g_App.errors.load() << L"\n";
  report << L"----------------------------------------\n";
  report << L"WINNER: Interval " << (g_App.benchWinner + 1) << L" ("
         << FmtNum(g_App.benchRates[g_App.benchWinner]) << L" Jobs/s)\n";
  report << L"HASH: " << finalHash << L"\n";
  report << L"Result file: " << (proof.written ? proof.path : std::wstring(L"write failed"))
         << (proof.proofUsable ? L"" : L" (proof unusable: " + ToWide(proof.proofProblem) + L")")
         << L"\n";
  report << L"========================================";
  g_App.LogRaw(report.str());
  g_App.Log(L"Benchmark Finished. Hash: " + finalHash);

  if (g_App.autoStopBenchmark) {
    SetWork(0, 0, false, false);
    g_App.running = false;
    JournalEnd(); // the worker pool stays, parked
    g_App.Log(L"Auto-stopped benchmark to reduce CPU load.");
  }
#ifdef PLATFORM_WINDOWS
  if (g_MainWindow)
    InvalidateRect(g_MainWindow, nullptr, FALSE);
#endif
}

void Watchdog() {
  DisablePowerThrottling();
  uint64_t runStart = 0;
  bool warmingUp = false, lastRunning = false;
  RateMeter rate; // display rate (sliding window; RateMeter.h)
  uint64_t lastPowerDropped = 0;
  uint64_t lastHealthLogTick = GetTick();
  // Scored benchmark window (BenchProof.h): minutes and power follow its
  // generation; each generation is cut exactly once.
  BenchPowerStats benchPower; // readings inside the scored benchmark window
  // Power of the current run after a 2 s warm-up (the benchmark has its own
  // scored window). Reported once, when the run or its mode ends.
  BenchPowerStats runPower;
  int runPowerMode = -1;
  auto finishRunPower = [&] {
    if (!runPower.samples) return;
    g_App.runAvgWatts = runPower.AvgWatts();
    g_App.runPowerSamples = runPower.samples;
    g_App.Log(L"Run power (" + GetModeName(runPowerMode) + L", after warm-up): " +
              FormatPowerStats(runPower));
    runPower = BenchPowerStats();
  };
  uint64_t windowGen = 0, cutGen = 0;
  uint32_t minutesLogged = 0;
  StartWheaMonitor();
  StallDetector stalls(StallChecks(), EndlessJobChecks());
  ErrorStop errorStop(12); // up to 3 s for the runs that name the faulty CPU

  while (!g_App.quit) {
    bool currentRunning = g_App.running;
    if (currentRunning || lastRunning) PollWheaMonitor();
    else DrainWheaMonitor(); // idle: keep finished-run counts frozen, drop backlog
    uint64_t now = GetTick();
    uint64_t totalShaders = 0;
    for (const auto &w : g_Workers)
      totalShaders += w->localShaders.load(std::memory_order_relaxed);
    g_App.shaders = totalShaders;

    if (g_App.resetTimer.exchange(false)) {
      finishRunPower(); // restarted without a stop (mode or ISA change)
      g_App.runAvgWatts = -1.0;
      g_App.runPowerSamples = 0;
      g_App.elapsed = 0;
      runStart = now;
      warmingUp = true;
      g_App.currentRate = 0;
      g_App.benchWinner = -1;
      g_App.benchComplete = false;
      for (int i = 0; i < 3; ++i)
        g_App.benchRates[i] = 0;
      rate.Reset(now, g_App.shaders);
      stalls.Reset();
      lastHealthLogTick = now;
    }

    if (currentRunning && !lastRunning) {
      g_App.resetTimer = true;
      g_App.benchComplete = false;
      g_App.benchWinner = -1;
      for (int i = 0; i < 3; ++i)
        g_App.benchRates[i] = 0;
    }
    if (!currentRunning && lastRunning) {
      LogVerifySummary();
      finishRunPower();
    }
    lastRunning = currentRunning;

    if (currentRunning) {
      CheckStalledWorkers(stalls);
      JournalRefresh();
      if (g_App.elapsed == 0 && runStart == 0) runStart = now;
      if (g_App.mode == MODE_STORAGE) {
        const StorageStart start = GlobalStoragePrep().Check(StallChecks());
        if (start == StorageStart::Starts)
          g_App.Log(L"Storage test: run time starts now, " + std::to_wstring(GlobalStoragePrep().Ready()) + L"/" +
                    std::to_wstring(WorkAssignment::Unpack(g_App.assignment.load()).io) +
                    L" worker(s) have their file ready");
        if (start != StorageStart::Running) runStart = now;
      }
      g_App.elapsed = (now - runStart) / 1000;

      if (warmingUp) {
        if (now - runStart > 2000) {
          warmingUp = false;
          rate.Reset(now, g_App.shaders);
        }
      } else {
        const uint64_t r = rate.Sample(now, g_App.shaders, RateWindowMs(g_App.mode == MODE_BENCHMARK));
        if (rate.SpanMs() >= 1000) g_App.currentRate = r; // first reading after 1 s, as before
      }

      const bool benchMode = g_App.mode == MODE_BENCHMARK;
      const BenchWindowView win = benchMode ? BenchWindowNow() : BenchWindowView{};
      if (win.generation != windowGen) { // a new scored window: fresh minutes and power
        windowGen = win.generation;
        minutesLogged = 0;
        benchPower = BenchPowerStats();
      }
      const bool windowOpen = win.generation && win.generation != cutGen;
      // Every reading (contiguous 1 s windows) is logged; power_measure.py
      // averages them, so none may be skipped between watchdog iterations.
      uint64_t dropped = 0;
      for (const CpuPowerSample &power : TakePowerSamples(&dropped)) {
        if (power.tick < runStart) continue;
        g_App.Log(FormatPowerSampleLog(power, power.tick - runStart, totalShaders));
        if (windowOpen && power.tick >= win.startTick &&
            power.tick < win.startTick + (uint64_t)win.seconds * 1000)
          benchPower.Add(power);
        GlobalPowerHistory().Add(power);
        const uint64_t limit = g_App.maxDuration.load(); // 0 = none
        if (!benchMode && power.tick - runStart >= 2000 &&
            (limit == 0 || (power.tick - runStart) / 1000 < limit)) {
          const int mode = g_App.mode;
          if (mode != runPowerMode) finishRunPower();
          runPowerMode = mode;
          runPower.Add(power);
        }
      }
      if (dropped != lastPowerDropped) {
        g_App.Log(L"Power: " + std::to_wstring(dropped - lastPowerDropped) +
                  L" readings dropped (watchdog stalled)");
        lastPowerDropped = dropped;
      }
      if (now - lastHealthLogTick >= 60000) {
        lastHealthLogTick = now;
        LogVerifySummary();
      }

      if (windowOpen) {
        // Minute rates from the exact per-minute job counts (finish times).
        for (; minutesLogged < win.minutesClosed; ++minutesLogged) {
          const uint32_t k = minutesLogged;
          g_App.benchRates[k] = BenchMinuteRate(win.minuteJobs[k]);
          BenchHashInput in;
          in.r0 = g_App.benchRates[0];
          in.r1 = g_App.benchRates[1];
          in.r2 = g_App.benchRates[2];
          std::wstring hash = GenerateBenchmarkHash(in);
          g_App.SetBenchHash(hash);
          g_App.Log(L"Benchmark Minute " + std::to_wstring(k + 1) + L": " +
                    FmtNum(g_App.benchRates[k]) + L" Jobs/s (" + std::to_wstring(win.minuteJobs[k]) +
                    L" jobs) | Hash: " + hash + L" (v" + std::wstring(APP_VERSION) + L")");
        }
        // Power windows produce no score or result; a shortened window
        // (--bench-window) still gets its proof, marked incomplete.
        if (win.closed && !g_RunOpts.powerWindow) {
          cutGen = win.generation;
          g_App.benchComplete = true;
          if (win.seconds == (uint32_t)BENCHMARK_DURATION_SEC)
            FinishBenchmark(benchPower, win.generation);
          else
            CutBenchProof(benchPower, win.generation, (double)win.seconds, false);
        }
      }

      // The window starts with the jobs (after this thread saw `running`), so
      // its deadline can lie a few ms past the duration limit: a scored
      // window is cut first, then the run stops (next iteration at most).
      const bool cutPending = benchMode && !g_RunOpts.powerWindow && win.generation &&
                              win.generation != cutGen;
      const wchar_t *stopReason = nullptr;
      if (g_App.maxDuration.load() > 0 && runStart > 0 && !cutPending &&
          (now - runStart) / 1000 >= g_App.maxDuration.load())
        stopReason = L"Max duration reached. Stopping.";
      else if (g_RunOpts.stopOnError &&
               errorStop.Due(g_App.errors.load(), GlobalRelayTable().UnsettledDisputes()))
        stopReason = L"Error found (--stop-on-error). Stopping.";
      else if (g_RunOpts.stopOnWhea && WheaCpuOrMemoryErrors() > 0)
        stopReason = L"Windows reported a CPU or memory error (--stop-on-whea). Stopping.";
      if (stopReason) {
        PollWheaMonitor(); // capture any event from the last tick before the summary
        g_App.running = false;
        g_App.quit = true;
        g_App.Log(stopReason);
        LogVerifySummary();
#ifdef PLATFORM_WINDOWS
        if (g_MainWindow)
          InvalidateRect(g_MainWindow, nullptr, FALSE);
#endif
      }
    } else {
      runStart = 0;
      TakePowerSamples(); // readings outside a run are not logged
    }

    std::this_thread::sleep_for(250ms); // UI/accounting cadence
#ifdef PLATFORM_WINDOWS
    if (g_MainWindow && (g_App.running || g_App.benchComplete) && !IsIconic(g_MainWindow))
      InvalidateRect(g_MainWindow, nullptr, FALSE);
#endif
  }
  finishRunPower(); // duration limit, Ctrl+C or window closed
  StopWheaMonitor(lastRunning);
}
