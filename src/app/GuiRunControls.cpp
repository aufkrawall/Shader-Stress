// GuiRunControls.cpp - isolated workload selection and GUI worker pool sizing.
#include "app/GuiRunControls.h"
#include "core/Topology.h"
#include "engine/Scheduler.h"

namespace {
HWND s_workloadControl = nullptr;
HWND s_threadsControl = nullptr;
constexpr RunMode kIsolatedModes[] = {MODE_DECOMPRESS, MODE_COMPILE, MODE_STORAGE, MODE_RAM};

} // namespace

bool UsesModeWorkload() {
  return SendMessageW(s_workloadControl, CB_GETCURSEL, 0, 0) <= 0;
}

void CreateRunControls(HWND parent, HFONT font) {
  const auto addCombo = [&](int id, int x, int width) {
    HWND combo = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST,
                                 S(x), S(kRunOptionsTop), S(width), S(280), parent,
                                 (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(combo, WM_SETFONT, (WPARAM)font, TRUE);
    return combo;
  };
  s_workloadControl = addCombo(kWorkloadControl, 91, 260);
  for (const wchar_t *name : {L"Use selected mode", L"Decompression only", L"Shader compilation only",
                              L"I/O stress only", L"RAM stress only"})
    SendMessageW(s_workloadControl, CB_ADDSTRING, 0, (LPARAM)name);
  SendMessageW(s_workloadControl, CB_SETCURSEL, 0, 0);

  s_threadsControl = addCombo(kThreadsControl, 435, 165);
  const size_t slots = GetTopology().cpus.size();
  const std::wstring all = L"All (" + std::to_wstring(slots) + L")";
  SendMessageW(s_threadsControl, CB_ADDSTRING, 0, (LPARAM)all.c_str());
  for (size_t n = 1; n <= slots; ++n)
    SendMessageW(s_threadsControl, CB_ADDSTRING, 0, (LPARAM)std::to_wstring(n).c_str());
  SendMessageW(s_threadsControl, CB_SETCURSEL, 0, 0);
}

void SyncRunControls() {
  const BOOL enabled = !g_App.running.load();
  if (IsWindowEnabled(s_workloadControl) != enabled) EnableWindow(s_workloadControl, enabled);
  if (IsWindowEnabled(s_threadsControl) != enabled) EnableWindow(s_threadsControl, enabled);
}

void ApplyGuiThreadCount() {
  const int requested = (int)SendMessageW(s_threadsControl, CB_GETCURSEL, 0, 0);
  const int limit = requested > 0 ? requested : (int)GetTopology().cpus.size();
  if (limit == (int)g_Workers.size()) return;

  // No worker or watchdog can keep a reference into the old pool.
  g_App.quit = true;
  g_WdThread.reset();
  StopWorkerPool();
  g_RunOpts.threadLimit = limit;
  CreateWorkerPool();
  g_App.quit = false;
  g_WdThread = std::make_unique<ThreadWrapper>();
  g_WdThread->t = std::thread(Watchdog);
}
int SelectedGuiMode(int mixedMode) {
  const auto pick = SendMessageW(s_workloadControl, CB_GETCURSEL, 0, 0);
  return pick > 0 && pick <= (LRESULT)std::size(kIsolatedModes) ? kIsolatedModes[pick - 1] : mixedMode;
}
