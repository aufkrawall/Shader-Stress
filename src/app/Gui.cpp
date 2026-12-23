// Gui.cpp - Windows GDI GUI, button handling, painting
#include "app/GuiRunControls.h"
#include "engine/AuxStress.h"
#include "engine/BenchProof.h"
#include "engine/Scheduler.h"
#include "engine/StoragePrep.h"
#include "core/RunJournal.h"
#include "core/Topology.h"
#include "core/WheaMonitor.h"
#include "engine/Verification.h"
#include <CommCtrl.h>
#include <shlobj.h>
#include <sstream>

// GDI Resources
HFONT g_Font = nullptr;
HBRUSH g_BgBrush = nullptr;
HBRUSH g_BtnActive = nullptr;
HBRUSH g_BtnInactive = nullptr;
HBRUSH g_BtnDisabled = nullptr;
static HBRUSH s_EditBrush = nullptr;

// Backbuffer resources
static HDC s_memDC = nullptr;
static HBITMAP s_memBM = nullptr;
static int s_width = 0, s_height = 0;

// Clipboard state (accessed from WM_TIMER and WM_PAINT)
static std::wstring s_lastCopiedHash;
static uint64_t s_clipboardNotifyTime = 0;

static int s_mixedMode = MODE_DYNAMIC;

// Copies the current benchmark log to the clipboard when a new hash is detected.
// Called from the timer handler (not from WM_PAINT) to keep painting lightweight.
static void CheckCopyToClipboard(HWND hwnd) {
  std::wstring currentHash = g_App.GetBenchHash();
  if (!currentHash.empty() && currentHash != s_lastCopiedHash) {
    s_lastCopiedHash = currentHash;

    std::wstringstream ss;
    auto historySnapshot = g_App.GetLogHistorySnapshot();
    for (const auto &line : historySnapshot) {
      ss << line << L"\n";
    }
    std::wstring fullText = ss.str();

    if (OpenClipboard(hwnd)) {
      EmptyClipboard();
      size_t bytes = (fullText.size() + 1) * sizeof(wchar_t);
      HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
      if (hMem) {
        void *dst = GlobalLock(hMem);
        if (dst) {
          memcpy(dst, fullText.c_str(), bytes);
          GlobalUnlock(hMem);
          if (!SetClipboardData(CF_UNICODETEXT, hMem))
            GlobalFree(hMem);
        } else {
          GlobalFree(hMem);
        }
      }
      CloseClipboard();
      s_clipboardNotifyTime = GetTickCount64();
    }
  }
}

// Forward declarations
void ShowVerifyDialog(HWND parent);

// I/O tester folder field (second row, between the checkbox and Verify Hash).
constexpr int kIoFieldLeft = 290, kIoFieldRight = 600;

static std::wstring IoFolderLabel() {
  const std::wstring dir = IoDirectory();
  return L"I/O folder: " + (dir.empty() ? std::wstring(L"temp (default)") : dir);
}

// Folder picker for the storage tester. A running tester is released so the
// stream worker recreates its file in the new folder on its next job.
static void ChooseIoFolder(HWND h) {
  const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
  BROWSEINFOW bi{};
  bi.hwndOwner = h;
  bi.lpszTitle = L"Folder for the storage tester's temporary file (it tests this drive)";
  bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
  PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
  if (pidl) {
    wchar_t dir[MAX_PATH] = {};
    if (SHGetPathFromIDListW(pidl, dir) && IsUsableIoDirectory(dir)) {
      SetIoDirectory(dir);
      CleanIoFolderOnce();
      const bool restarted = ReleaseIoStream();
      g_App.Log(L"I/O folder set to " + std::wstring(dir) +
                (restarted ? L" (storage tester restarts there)" : L" (applies when the storage tester starts)"));
    } else {
      g_App.Log(L"I/O folder not changed: the selection is not a usable directory");
    }
    CoTaskMemFree(pidl);
  }
  if (SUCCEEDED(co)) CoUninitialize();
}

// Fresh counters and job stream for a (re)started run (caller holds g_StateMtx).
static void ResetRunState() {
  g_App.shaders = 0;
  g_App.elapsed = 0;
  g_App.loops = 0;
  g_App.currentPhase = 0;
  g_App.errors = 0;
  for (auto &w : g_Workers)
    w->localShaders = 0;
  ResetVerification();
}

void InitGDI() {
  g_Font = CreateFontW(-(int)(16 * g_Scale), 0, 0, 0, FW_NORMAL, 0, 0, 0,
                       DEFAULT_CHARSET, 0, 0, 0, 0, L"Segoe UI");
  g_BgBrush = CreateSolidBrush(RGB(20, 20, 20));
  g_BtnActive = CreateSolidBrush(RGB(60, 100, 160));
  g_BtnInactive = CreateSolidBrush(RGB(50, 50, 50));
  g_BtnDisabled = CreateSolidBrush(RGB(30, 30, 30));
  s_EditBrush = CreateSolidBrush(RGB(40, 40, 40));
}

void CleanupGDI() {
  DeleteObject(g_Font);
  DeleteObject(g_BgBrush);
  DeleteObject(g_BtnActive);
  DeleteObject(g_BtnInactive);
  DeleteObject(g_BtnDisabled);
  DeleteObject(s_EditBrush);
}

LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
  if (m == WM_CREATE) {
    CreateRunControls(h, g_Font);
    return 0;
  }
  if (m == WM_COMMAND && LOWORD(w) == kWorkloadControl && HIWORD(w) == CBN_SELCHANGE &&
      !g_App.running) {
    g_App.mode = SelectedGuiMode(s_mixedMode);
    g_App.Log(L"Mode changed to: " + GetModeName(g_App.mode.load()));
    InvalidateRect(h, nullptr, FALSE);
    return 0;
  }
  if (m == WM_CTLCOLORLISTBOX || m == WM_CTLCOLOREDIT || m == WM_CTLCOLORSTATIC) {
    SetTextColor((HDC)w, RGB(225, 225, 225));
    SetBkColor((HDC)w, RGB(40, 40, 40));
    return (LRESULT)s_EditBrush;
  }
  if (m == WM_ENDSESSION && w) {
    JournalEnd(); // Windows is shut down on purpose: no notice at the next start
    return 0;
  }
  if (m == WM_DESTROY) {
    if (s_memDC)
      DeleteDC(s_memDC);
    if (s_memBM)
      DeleteObject(s_memBM);
    g_App.running = false;
    g_App.quit = true;
    PostQuitMessage(0);
    return 0;
  }
  if (m == WM_PAINT) {
    PAINTSTRUCT ps;
    BeginPaint(h, &ps);
    RECT rc;
    GetClientRect(h, &rc);

    if (rc.right != s_width || rc.bottom != s_height || !s_memDC) {
      if (s_memDC) {
        DeleteDC(s_memDC);
        DeleteObject(s_memBM);
      }
      s_memDC = CreateCompatibleDC(ps.hdc);
      s_memBM = CreateCompatibleBitmap(ps.hdc, rc.right, rc.bottom);
      SelectObject(s_memDC, s_memBM);
      s_width = rc.right;
      s_height = rc.bottom;
    }

    FillRect(s_memDC, &rc, g_BgBrush);
    SetBkMode(s_memDC, TRANSPARENT);
    SetTextColor(s_memDC, RGB(200, 200, 200));
    HFONT oldFont = (HFONT)SelectObject(s_memDC, g_Font);

    auto btn = [&](int id, const wchar_t *txt, int x, int y, bool active,
                   bool enabled = true) {
      (void)id;
      RECT r{x, y, x + S(140), y + S(30)};
      HBRUSH b =
          enabled ? (active ? g_BtnActive : g_BtnInactive) : g_BtnDisabled;
      FillRect(s_memDC, &r, b);
      if (!enabled)
        SetTextColor(s_memDC, RGB(80, 80, 80));
      DrawTextW(s_memDC, txt, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
      if (!enabled)
        SetTextColor(s_memDC, RGB(200, 200, 200));
    };

    bool run = g_App.running;
    const bool modeOptions = UsesModeWorkload();
    btn(1, run ? L"STOP" : L"START", S(10), S(10), run);
    btn(2, L"Dynamic", S(160), S(10), g_App.mode == MODE_DYNAMIC, modeOptions);
    btn(3, L"Steady", S(310), S(10), g_App.mode == MODE_STEADY, modeOptions);
    btn(4, L"Benchmark", S(460), S(10), g_App.mode == MODE_BENCHMARK, modeOptions);
    btn(5, L"Core Cycle", S(610), S(10), g_App.mode == MODE_CORE_CYCLE, modeOptions);

    int y2 = S(50);
    int sel = g_App.selectedWorkload.load();
#if defined(_M_ARM64) || defined(__aarch64__)
    bool has512 = false;
    bool hasAVX2 = false;
#else
    bool has512 = g_Cpu.hasAVX512F && !g_ForceNoAVX512;
    bool hasAVX2 = g_Cpu.hasAVX2 && !g_ForceNoAVX2;
#endif

    // Workload selection - MAX POWER variants + Realistic
    btn(10, L"Auto", S(10), y2, sel == WL_AUTO, modeOptions);
    btn(11, L"AVX-512", S(160), y2, sel == WL_AVX512, modeOptions && has512);
    btn(12, L"AVX2", S(310), y2, sel == WL_AVX2, modeOptions && hasAVX2);
#if defined(_M_ARM64) || defined(__aarch64__)
    btn(13, L"NEON (Synthetic)", S(460), y2, sel == WL_SCALAR, modeOptions);
#else
    btn(13, L"SSE2 (Synthetic)", S(460), y2, sel == WL_SCALAR, modeOptions);
#endif
    btn(14, L"Scalar (Realistic)", S(610), y2,
        sel == WL_SCALAR_SIM || g_App.mode == MODE_COMPILE,
        modeOptions || g_App.mode == MODE_COMPILE);

    RECT workloadLabel{S(10), S(kRunOptionsTop), S(90), S(150)};
    RECT threadsLabel{S(367), S(kRunOptionsTop), S(434), S(150)};
    DrawTextW(s_memDC, L"Workload", -1, &workloadLabel, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
    DrawTextW(s_memDC, L"Threads", -1, &threadsLabel, DT_LEFT | DT_SINGLELINE | DT_VCENTER);

    // Second row - Checkbox for auto-stop and Verify Hash button
    int y3 = S(90);

    // Checkbox: Stop after 3 minutes
    {
      int cbX = S(10), cbY = y3, cbSize = S(16);
      RECT cbRect = {cbX, cbY, cbX + cbSize, cbY + cbSize};
      // Draw checkbox border
      FrameRect(s_memDC, &cbRect, (HBRUSH)GetStockObject(WHITE_BRUSH));
      // Draw checkmark if enabled
      if (g_App.autoStopBenchmark) {
        HPEN oldPen = (HPEN)SelectObject(s_memDC, GetStockObject(WHITE_PEN));
        MoveToEx(s_memDC, cbX + S(3), cbY + S(8), nullptr);
        LineTo(s_memDC, cbX + S(6), cbY + S(12));
        LineTo(s_memDC, cbX + S(13), cbY + S(4));
        SelectObject(s_memDC, oldPen);
      }
      // Label
      SetTextColor(s_memDC, RGB(200, 200, 200));
      RECT labelRect = {cbX + cbSize + S(6), cbY - S(2), S(280), cbY + S(20)};
      DrawTextW(s_memDC, L"Stop benchmark after 3 minutes", -1, &labelRect,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    // Note about workloads - positioned at bottom right
    {
      SetTextColor(s_memDC, RGB(120, 120, 120)); // Dimmed text
      RECT noteRect = {S(420), S(615), S(750), S(725)};
      DrawTextW(s_memDC,
                L"Every job runs twice on different cores and is\n"
                L"compared; RAM/IO data and decompression output are\n"
                L"verified too. Any error means the system is unstable.\n"
                L"Jobs/s is not comparable across ISAs.",
                -1, &noteRect, DT_LEFT | DT_WORDBREAK);
      SetTextColor(s_memDC, RGB(200, 200, 200)); // Restore color
    }

    btn(20, L"Verify Hash", S(610), y3, false);
    {
      RECT r{S(kIoFieldLeft), y3, S(kIoFieldRight), y3 + S(30)};
      FillRect(s_memDC, &r, g_BtnInactive);
      RECT t{r.left + S(8), r.top, r.right - S(8), r.bottom};
      const std::wstring label = IoFolderLabel();
      DrawTextW(s_memDC, label.c_str(), -1, &t,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS);
    }

    std::wstring modeName = GetModeName(g_App.mode.load());
    std::wstring activeISA = modeOptions ? GetResolvedISAName(sel) : L"—";
    if (g_App.mode == MODE_COMPILE) activeISA = GetResolvedISAName(WL_SCALAR_SIM);
    const int patternIsa = PatternWorkloadNow();
    if ((g_App.mode == MODE_DYNAMIC || g_App.mode == MODE_CORE_CYCLE) && patternIsa >= 0)
      activeISA = L"Auto, now " + GetResolvedISAName(patternIsa);

    std::wstring part1 =
        L"Shader Stress " + APP_VERSION + L"\nOS: Windows (" + GetArchName() +
        L")  |  " + TopologySummary() + L"\nMode: " + modeName + L"\nActive ISA: " +
        activeISA + L"\nJobs Done: " + FmtNum(g_App.shaders) +
        L"\n\n--- Performance ---\nRate (Jobs/s): " + FmtNum(g_App.currentRate) +
        L"\nTime: " + FmtTime(g_App.elapsed);
    if (g_App.running && g_App.mode == MODE_STORAGE && GlobalStoragePrep().Waiting())
      part1 += L" (writing the test files first)";
    std::wstring power = FormatPowerReadout(SampleCpuPower());
    if (!power.empty()) part1 += L"\nCPU Package Power: " + power;

    if (g_App.mode == MODE_DYNAMIC) {
      int ph = g_App.currentPhase.load();
      part1 += L"\nPhase: " + std::to_wstring(ph) + L" / " +
               std::to_wstring(DYNAMIC_PHASES) + L"  (" + DynamicPhaseName(ph) + L")";
      part1 += L"\nLoop: " + std::to_wstring(g_App.loops);
    } else if (g_App.mode == MODE_CORE_CYCLE) {
      int core = g_App.cycleCore.load();
      int64_t left = (int64_t)g_App.cycleNextTick.load() - (int64_t)GetTickCount64();
      part1 += L"\nCore: " + (core >= 0 ? std::to_wstring(core + 1) : std::wstring(L"-")) +
               L" / " + std::to_wstring(CoreCycleCoreCount()) + L"  (next in " +
               std::to_wstring(std::max<int64_t>(0, left / 1000)) + L" s)";
      part1 += L"\nLoop: " + std::to_wstring(g_App.loops);
    } else if (g_App.mode == MODE_BENCHMARK) {
      part1 += L"\n\n--- Benchmark Rounds (60s each) ---";
      part1 += L"\n1st Minute: " +
               (g_App.benchRates[0] > 0
                    ? FmtNum(g_App.benchRates[0])
                    : (g_App.elapsed < 60 && run ? L"Running..." : L"-"));
      part1 += L"\n2nd Minute: " +
               (g_App.benchRates[1] > 0
                    ? FmtNum(g_App.benchRates[1])
                    : (g_App.elapsed >= 60 && g_App.elapsed < 120 && run
                           ? L"Running..."
                           : L"-"));
      part1 += L"\n3rd Minute: " +
               (g_App.benchRates[2] > 0
                    ? FmtNum(g_App.benchRates[2])
                    : (g_App.elapsed >= 120 && g_App.elapsed < 180 && run
                           ? L"Running..."
                           : L"-"));
      // Hash is displayed on the right side, not here
      if (g_App.benchComplete && g_App.benchWinner != -1) {
        part1 +=
            L"\n\nWINNER: Interval " + std::to_wstring(g_App.benchWinner + 1);
        const BenchResultSummary online = LastBenchResult();
        if (online.written) {
          part1 += L"\nOnline score: " + FmtFixed(online.onlineScore, 1) + L" Jobs/s";
          if (online.avgWatts > 0)
            part1 += L" @ " + FmtFixed(online.avgWatts, 1) + L" W = " +
                     FmtFixed(online.onlineScore / online.avgWatts, 2) + L" Jobs/s/W";
        }
        part1 += L"\n(Results written to ShaderStress.log)";
      }
    }

    VerifyStats vs = GetVerifyStats();
    std::wstring partError = L"Errors: " + FmtNum(g_App.errors) + L"  (CPU " +
                             FmtNum(vs.cpuErrors) + L", RAM " + FmtNum(vs.ramErrors) +
                             L", I/O " + FmtNum(vs.ioErrors) + L")";
    std::wstring errCpus = FormatErrorCpus(3);
    const std::wstring whea = FormatWheaCounts();
    if (!errCpus.empty())
      partError += L"\nError CPUs: " + errCpus;
    const std::wstring first = FormatFirstError();
    if (!first.empty()) partError += L"\nFound: " + first;
    const std::wstring unfinished = PreviousRunNotice();
    const bool warn = !whea.empty() || !unfinished.empty() || !CoverageGaps().empty();
    if (!whea.empty()) partError += L"\nReported by Windows (WHEA): " + whea;
    if (!unfinished.empty()) partError += L"\n" + unfinished;
    const std::wstring gaps = FormatCoverageGaps();
    if (!gaps.empty()) partError += L"\n" + gaps;
    AuxStatus aux = GetAuxStatus();
    std::wstring part3 = L"\nVerified: " + FmtNum(vs.pairsMatched) + L" job pairs, " +
                         FmtNum(vs.goldenChecks) + L" golden, " + FmtNum(vs.decompPasses) +
                         L" decompress passes";
    part3 += L"\n\n--- Stress Status ---";
    const WorkAssignment wa = WorkAssignment::Unpack(g_App.assignment.load());
    part3 += L"\nWorker Threads: " + FmtNum(wa.Active()) + L" of " +
             std::to_wstring(g_Workers.size()) + L" (one per logical CPU)";
    part3 += L"\n  > Sim Compilers: " + FmtNum(g_App.activeCompilers);
    part3 += L"\n  > Decompressors: " + FmtNum(g_App.activeDecomp);
    if (wa.handoff) part3 += L"\n  > Frame Tasks: " + FmtNum((uint64_t)wa.handoff);
    part3 += L"\nRAM Tester: " + std::wstring(g_App.ramActive ? L"ACTIVE" : L"Idle");
    if (wa.ram) part3 += L" [" + std::to_wstring(wa.ram) + L" worker(s)]";
    if (aux.ramBytes)
      part3 += L" (" + FmtBytes(aux.ramBytes) + L", " + std::to_wstring(aux.ramPasses) +
               L" passes, " + FmtBytes(vs.ramBytesVerified) + L" verified)";
    part3 += L"\nI/O Tester: " + std::wstring(wa.io ? L"ACTIVE" : L"Idle");
    if (wa.io) part3 += L" [" + std::to_wstring(wa.io) +
                        (g_App.mode == MODE_STORAGE ? L" worker(s)]" : L" worker: decode + I/O]");
    if (vs.ioBytesVerified)
      part3 += L" (" + FmtBytes(vs.ioBytesVerified) + L" verified)";

    RECT tr{S(20), S(163), S(740), S(725)};
    DrawTextW(s_memDC, part1.c_str(), -1, &tr, DT_LEFT | DT_NOCLIP);
    RECT measure = tr;
    DrawTextW(s_memDC, part1.c_str(), -1, &measure, DT_LEFT | DT_CALCRECT);
    tr.top += (measure.bottom - measure.top);

    if (g_App.errors > 0)
      SetTextColor(s_memDC, RGB(255, 80, 80));
    else if (warn)
      SetTextColor(s_memDC, RGB(255, 200, 80)); // a warning sign, not a wrong result
    else
      SetTextColor(s_memDC, RGB(80, 255, 80));
    DrawTextW(s_memDC, partError.c_str(), -1, &tr, DT_LEFT | DT_NOCLIP | DT_WORDBREAK);
    measure = tr;
    DrawTextW(s_memDC, partError.c_str(), -1, &measure, DT_LEFT | DT_CALCRECT | DT_WORDBREAK);
    tr.top += (measure.bottom - measure.top);

    SetTextColor(s_memDC, RGB(200, 200, 200));
    DrawTextW(s_memDC, part3.c_str(), -1, &tr, DT_LEFT | DT_NOCLIP);

    // Draw hash on right side (Moved left to avoid clipping)
    std::wstring paintHash = g_App.GetBenchHash();
    if (g_App.mode == 0 && !paintHash.empty()) {
      SetTextColor(s_memDC, RGB(120, 200, 255)); // Light blue for hash
      // Moved from 610 to 480 to give more room
      RECT hashRect = {S(480), S(163), S(750), S(220)};
      std::wstring hashLabel = L"Hash:\n" + paintHash;
      DrawTextW(s_memDC, hashLabel.c_str(), -1, &hashRect, DT_LEFT | DT_NOCLIP);
    }

    // Notification
    if (s_clipboardNotifyTime > 0 && (GetTickCount64() - s_clipboardNotifyTime < 5000)) {
      SetTextColor(s_memDC, RGB(80, 255, 80));
      RECT noteRect = {S(480), S(220), S(750), S(260)};
      DrawTextW(s_memDC, L"[Copied to Clipboard]", -1, &noteRect,
                DT_LEFT | DT_NOCLIP);
    }
    SetTextColor(s_memDC, RGB(200, 200, 200));

    BitBlt(ps.hdc, 0, 0, rc.right, rc.bottom, s_memDC, 0, 0, SRCCOPY);
    SelectObject(s_memDC, oldFont);
    EndPaint(h, &ps);
    return 0;
  }
  if (m == WM_LBUTTONDOWN) {
    int x = GET_X_LPARAM(l);
    int y = GET_Y_LPARAM(l);

    if (y > S(10) && y < S(40)) {
      bool clickedStart = (x > S(10) && x < S(150));
      int newMode = -1;
      if (x > S(160) && x < S(300))
        newMode = MODE_DYNAMIC;
      else if (x > S(310) && x < S(450))
        newMode = MODE_STEADY;
      else if (x > S(460) && x < S(600))
        newMode = MODE_BENCHMARK;
      else if (x > S(610) && x < S(750))
        newMode = MODE_CORE_CYCLE;

      std::lock_guard<std::mutex> lock(g_StateMtx);

      auto ResetState = ResetRunState;

      if (clickedStart) {
        if (CrashReportActive()) {
          // The crash message is open; the program ends with it.
        } else if (!g_App.running && WorkersStuck()) {
          MessageBoxW(h, L"A worker thread of the last run never stopped: its job loops forever, which "
                         L"points to an unstable CPU or RAM.\n\nRestart ShaderStress to run another test.",
                      L"ShaderStress", MB_OK | MB_ICONWARNING);
        } else if (!g_App.running) {
          ApplyGuiThreadCount();
          g_App.running = true;
          g_App.Log(L"State changed: STARTED");
          g_App.resetTimer = true; // Only reset on START
          ResetState();
          StartModeWork();
        } else {
          g_App.running = false;
          g_App.Log(L"State changed: STOPPED");
          if (g_DynThread && g_DynThread->t.joinable())
            g_DynThread->t.join();
          StopWorkerPool();
          // Do NOT reset timer or benchmark data on stop
        }
        SyncRunControls();
      } else if (UsesModeWorkload() && newMode != -1 && newMode != g_App.mode) {
        s_mixedMode = newMode;
        g_App.mode = newMode;
        g_App.Log(L"Mode changed to: " + GetModeName(newMode));

        // When switching to Benchmark, default to Realistic if currently on Auto
        if (newMode == 0 && g_App.selectedWorkload == WL_AUTO) {
          g_App.selectedWorkload = WL_SCALAR_SIM;
          g_ConfigVersion.fetch_add(1, std::memory_order_release);
          g_App.Log(L"Benchmark: Defaulting to " +
                    GetResolvedISAName(WL_SCALAR_SIM) + L" (can be changed)");
        } else if (newMode != 0 && g_App.selectedWorkload == WL_AUTO) {
          g_App.selectedWorkload = WL_AUTO;
          g_ConfigVersion.fetch_add(1, std::memory_order_release);
          g_App.Log(L"Workload reset to: " + GetResolvedISAName(WL_AUTO));
        }

        if (g_App.running) {
          g_App.resetTimer = true; // Reset when changing mode while running
          ResetState();
          StartModeWork();
        }
      }
      InvalidateRect(h, nullptr, FALSE);
    }
    if (UsesModeWorkload() && y > S(50) && y < S(80)) {
#if defined(_M_ARM64) || defined(__aarch64__)
      bool has512 = false;
      bool hasAVX2 = false;
#else
      bool has512 = g_Cpu.hasAVX512F && !g_ForceNoAVX512;
      bool hasAVX2 = g_Cpu.hasAVX2 && !g_ForceNoAVX2;
#endif

      int newSel = -1;
      if (x > S(10) && x < S(150))
        newSel = WL_AUTO;
      else if (x > S(160) && x < S(300) && has512)
        newSel = WL_AVX512;
      else if (x > S(310) && x < S(450) && hasAVX2)
        newSel = WL_AVX2;
      else if (x > S(460) && x < S(600))
        newSel = WL_SCALAR;
      else if (x > S(610) && x < S(750))
        newSel = WL_SCALAR_SIM;

      if (newSel != -1 && newSel != g_App.selectedWorkload) {
        g_ConfigVersion.fetch_add(1, std::memory_order_release);
        g_App.selectedWorkload = newSel;
        g_App.Log(L"User changed ISA to: " + GetResolvedISAName(newSel));
        if (g_App.running) {
          g_App.resetTimer = true;
          // A benchmark scores one workload over one window: restart it
          // (new job stream and window) instead of mixing ISAs in the proof.
          if (g_App.mode == MODE_BENCHMARK) {
            std::lock_guard<std::mutex> lock(g_StateMtx);
            g_App.Log(L"Benchmark restarted for the new ISA");
            ResetRunState();
            StartModeWork();
          }
        }
        InvalidateRect(h, nullptr, FALSE);
      }
    }
    // Second row - Checkbox and Verify Hash button
    if (y > S(90) && y < S(120)) {
      // Checkbox click area (checkbox + label)
      if (x > S(10) && x < S(280)) {
        g_App.autoStopBenchmark = !g_App.autoStopBenchmark;
        InvalidateRect(h, nullptr, FALSE);
      }
      if (x > S(kIoFieldLeft) && x < S(kIoFieldRight) &&
          !(g_App.running && g_App.mode == MODE_STORAGE)) {
        ChooseIoFolder(h);
        InvalidateRect(h, nullptr, FALSE);
      }
      if (x > S(610) && x < S(750)) {
        ShowVerifyDialog(h);
      }
    }
  }
  if (m == WM_TIMER) {
    SyncRunControls();
    CheckCopyToClipboard(h);
    InvalidateRect(h, nullptr, FALSE);
    return 0;
  }
  return DefWindowProc(h, m, w, l);
}

// Custom dark dialog state
static HWND g_HashEditBox = nullptr;
static std::wstring g_HashResult;
static bool g_HashValid = false;
static HashResult g_DecodedHash = {};

LRESULT CALLBACK HashDialogProc(HWND hwnd, UINT msg, WPARAM wParam,
                                LPARAM lParam) {
  switch (msg) {
  case WM_CREATE: {
    // Enable dark mode titlebar (Windows 10 1809+ / Windows 11)
    BOOL useDarkMode = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &useDarkMode, sizeof(useDarkMode));

    // Create Edit control for hash input
    g_HashEditBox = CreateWindowExW(
        0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
        S(20), S(60), S(360), S(28), hwnd, (HMENU)101, GetModuleHandle(nullptr),
        nullptr);
    SendMessage(g_HashEditBox, WM_SETFONT, (WPARAM)g_Font, TRUE);

    // Create Verify button (owner-drawn)
    CreateWindowExW(0, L"BUTTON", L"Verify",
                    WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, S(20), S(100), S(120),
                    S(30), hwnd, (HMENU)102, GetModuleHandle(nullptr), nullptr);

    // Create Close button (owner-drawn)
    CreateWindowExW(0, L"BUTTON", L"Close",
                    WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, S(260), S(100),
                    S(120), S(30), hwnd, (HMENU)103, GetModuleHandle(nullptr),
                    nullptr);

    g_HashResult = L"Enter a hash and click Verify";
    return 0;
  }
  case WM_DRAWITEM: {
    LPDRAWITEMSTRUCT dis = (LPDRAWITEMSTRUCT)lParam;
    if (dis->CtlType == ODT_BUTTON) {
      bool pressed = (dis->itemState & ODS_SELECTED) != 0;
      HBRUSH brush = pressed ? g_BtnActive : g_BtnInactive;
      FillRect(dis->hDC, &dis->rcItem, brush);

      SetBkMode(dis->hDC, TRANSPARENT);
      SetTextColor(dis->hDC, RGB(200, 200, 200));
      HFONT oldFont = (HFONT)SelectObject(dis->hDC, g_Font);

      wchar_t btnText[32];
      GetWindowTextW(dis->hwndItem, btnText, 32);
      DrawTextW(dis->hDC, btnText, -1, &dis->rcItem,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE);

      SelectObject(dis->hDC, oldFont);
      return TRUE;
    }
    break;
  }
  case WM_CTLCOLOREDIT:
  case WM_CTLCOLORSTATIC: {
    HDC hdc = (HDC)wParam;
    SetTextColor(hdc, RGB(200, 200, 200));
    SetBkColor(hdc, RGB(40, 40, 40));
    return (LRESULT)s_EditBrush;
  }
  case WM_CTLCOLORBTN: {
    return (LRESULT)g_BtnInactive;
  }
  case WM_ERASEBKGND: {
    HDC hdc = (HDC)wParam;
    RECT rc;
    GetClientRect(hwnd, &rc);
    FillRect(hdc, &rc, g_BgBrush);
    return 1;
  }
  case WM_PAINT: {
    PAINTSTRUCT ps;
    BeginPaint(hwnd, &ps);

    SetBkMode(ps.hdc, TRANSPARENT);
    SetTextColor(ps.hdc, RGB(200, 200, 200));
    HFONT oldFont = (HFONT)SelectObject(ps.hdc, g_Font);

    // Title
    RECT titleRect = {S(20), S(15), S(380), S(50)};
    DrawTextW(ps.hdc, L"Hash Verification", -1, &titleRect, DT_LEFT);

    // Input label
    RECT labelRect = {S(20), S(40), S(380), S(60)};
    DrawTextW(ps.hdc, L"Enter hash (SS4-... or legacy SS3-...):", -1, &labelRect,
              DT_LEFT);

    // Result area - extended to show all content
    RECT resultRect = {S(20), S(145), S(380), S(480)};
    if (g_HashValid) {
      SetTextColor(ps.hdc, RGB(80, 255, 80)); // Green for valid
    } else if (!g_HashResult.empty() &&
               g_HashResult.find(L"INVALID") != std::wstring::npos) {
      SetTextColor(ps.hdc, RGB(255, 80, 80)); // Red for invalid
    }
    DrawTextW(ps.hdc, g_HashResult.c_str(), -1, &resultRect,
              DT_LEFT | DT_WORDBREAK);

    SelectObject(ps.hdc, oldFont);
    EndPaint(hwnd, &ps);
    return 0;
  }
  case WM_COMMAND: {
    if (LOWORD(wParam) == 102) { // Verify button
      wchar_t hashBuf[64] = {0};
      GetWindowTextW(g_HashEditBox, hashBuf, 64);
      std::wstring hashInput = hashBuf;

      // Trim whitespace
      size_t start = hashInput.find_first_not_of(L" \t\r\n");
      size_t end = hashInput.find_last_not_of(L" \t\r\n");
      if (start != std::wstring::npos && end != std::wstring::npos) {
        hashInput = hashInput.substr(start, end - start + 1);
      }

      if (hashInput.empty()) {
        g_HashResult = L"Please enter a hash to verify.";
        g_HashValid = false;
      } else {
        g_DecodedHash = ValidateBenchmarkHash(hashInput);

        if (g_DecodedHash.valid) {
          g_HashValid = true;
          g_HashResult = L"Hash is VALID!\n\n";
          g_HashResult += L"Version: ShaderStress " +
                          std::to_wstring(g_DecodedHash.versionMajor) + L"." +
                          std::to_wstring(g_DecodedHash.versionMinor) + L"\n";
          g_HashResult += L"OS: " + GetOsName(g_DecodedHash.os) + L"\n";
          g_HashResult +=
              L"Arch: " + GetArchNameFromCode(g_DecodedHash.arch) + L"\n";
          g_HashResult +=
              L"CPU Hash: " + std::to_wstring(g_DecodedHash.cpuHash) + L"\n";
          g_HashResult += g_DecodedHash.format == 4 ? L"Format: SS4\n\n" : L"Format: legacy SS3\n\n";

          g_HashResult += L"Rates:\n";
          g_HashResult +=
              L"R0: " + std::to_wstring(g_DecodedHash.r0) + L" Jobs/s\n";
          g_HashResult +=
              L"R1: " + std::to_wstring(g_DecodedHash.r1) + L" Jobs/s\n";
          g_HashResult +=
              L"R2: " + std::to_wstring(g_DecodedHash.r2) + L" Jobs/s\n";
          if (g_DecodedHash.format == 4 && g_DecodedHash.onlineScore > 0) {
            g_HashResult += L"Online score: " + FmtFixed(g_DecodedHash.onlineScore, 2) + L" Jobs/s";
            if (g_DecodedHash.hasPower)
              g_HashResult += L" @ " + FmtFixed(g_DecodedHash.avgWatts, 1) + L" W = " +
                              FmtFixed(g_DecodedHash.onlineScore / g_DecodedHash.avgWatts, 2) +
                              L" Jobs/s/W";
            g_HashResult += g_DecodedHash.complete ? L"\n" : L" (incomplete)\n";
          }

          if (g_DecodedHash.versionMajor != APP_VERSION_MAJOR ||
              g_DecodedHash.versionMinor != APP_VERSION_MINOR) {
            g_HashResult += L"\n(Note: Hash is from a different version)\n";
          }
        } else {
          g_HashValid = false;
          g_HashResult = L"INVALID HASH\n\n";
          g_HashResult += L"\"" + hashInput + L"\"\n\n";
          g_HashResult += L"Possible reasons:\n";
          g_HashResult += L"- Hash is corrupted\n";
          g_HashResult += L"- Hash was modified";
        }
      }
      InvalidateRect(hwnd, nullptr, TRUE);
    }
    if (LOWORD(wParam) == 103) { // Close button
      DestroyWindow(hwnd);
    }
    return 0;
  }
  case WM_CLOSE:
    DestroyWindow(hwnd);
    return 0;
  case WM_DESTROY:
    g_HashEditBox = nullptr;
    g_HashResult.clear();
    return 0;
  }
  return DefWindowProc(hwnd, msg, wParam, lParam);
}

void ShowVerifyDialog(HWND parent) {
  // Register window class for dialog
  static bool registered = false;
  if (!registered) {
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = HashDialogProc;
    wc.hInstance = GetModuleHandle(nullptr);
    wc.lpszClassName = L"ShaderStressHashDialog";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = g_BgBrush;
    RegisterClassExW(&wc);
    registered = true;
  }

  // Get parent window position
  RECT parentRect;
  GetWindowRect(parent, &parentRect);
  int px = parentRect.left + (parentRect.right - parentRect.left - S(400)) / 2;
  int py = parentRect.top + (parentRect.bottom - parentRect.top - S(500)) / 2;

  // Create dialog window
  HWND dialog = CreateWindowExW(
      WS_EX_DLGMODALFRAME, L"ShaderStressHashDialog", L"Verify Hash",
      WS_POPUP | WS_VISIBLE | WS_CAPTION | WS_SYSMENU, px, py, S(400), S(500),
      parent, nullptr, GetModuleHandle(nullptr), nullptr);

  // Modal message loop
  EnableWindow(parent, FALSE);
  MSG msg;
  while (IsWindow(dialog) && GetMessage(&msg, nullptr, 0, 0)) {
    TranslateMessage(&msg);
    DispatchMessage(&msg);
  }
  EnableWindow(parent, TRUE);
  SetForegroundWindow(parent);
}

