// RunJournal.cpp - Run context and the on-disk record of an active run.
#include "core/RunJournal.h"
#include <cinttypes>
#include <cstring>
#ifndef PLATFORM_WINDOWS
#include <fcntl.h>
#include <sys/file.h>
#endif

namespace {
constexpr const char *kJournalFile = "ShaderStress-running.txt";
constexpr const char *kMagic = "ShaderStress run in progress";

std::mutex s_mtx;                // guards everything below
std::wstring s_context;
char s_crashContext[256] = "no run";
uint64_t s_startTick = 0;
bool s_active = false;
std::wstring s_notice;
#ifdef PLATFORM_WINDOWS
HANDLE s_file = INVALID_HANDLE_VALUE;
#else
int s_file = -1;
#endif

uint64_t NowEpoch() {
  return (uint64_t)std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

uint64_t BootEpoch() {
#ifdef PLATFORM_WINDOWS
  return NowEpoch() - GetTickCount64() / 1000;
#elif defined(PLATFORM_LINUX)
  timespec ts{};
  if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
  return NowEpoch() - (uint64_t)ts.tv_sec;
#else
  timeval tv{};
  size_t len = sizeof(tv);
  int mib[2] = {CTL_KERN, KERN_BOOTTIME};
  return sysctl(mib, 2, &tv, &len, nullptr, 0) == 0 ? (uint64_t)tv.tv_sec : 0;
#endif
}

// Opens (creates) the journal for this process alone; false if another running
// instance holds it or the folder is not writable.
bool OpenLocked() {
#ifdef PLATFORM_WINDOWS
  s_file = CreateFileA(kJournalFile, GENERIC_WRITE | DELETE, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
  return s_file != INVALID_HANDLE_VALUE;
#else
  s_file = open(kJournalFile, O_RDWR | O_CREAT, 0644);
  if (s_file >= 0 && flock(s_file, LOCK_EX | LOCK_NB) != 0) {
    close(s_file);
    s_file = -1;
  }
  return s_file >= 0;
#endif
}

void WriteRecord(const std::string &text) {
#ifdef PLATFORM_WINDOWS
  if (s_file == INVALID_HANDLE_VALUE) return;
  OVERLAPPED at{}; // offset 0
  DWORD done = 0;
  if (WriteFile(s_file, text.data(), (DWORD)text.size(), &done, &at)) FlushFileBuffers(s_file);
#else
  if (s_file < 0) return;
  if (pwrite(s_file, text.data(), text.size(), 0) == (ssize_t)text.size()) fsync(s_file);
#endif
}

// Deletes the file through the open handle (the lock never has a gap).
void DeleteOpenFile() {
#ifdef PLATFORM_WINDOWS
  if (s_file == INVALID_HANDLE_VALUE) return;
  FILE_DISPOSITION_INFO gone{};
  gone.DeleteFile = TRUE;
  SetFileInformationByHandle(s_file, FileDispositionInfo, &gone, sizeof(gone));
  CloseHandle(s_file);
  s_file = INVALID_HANDLE_VALUE;
#else
  if (s_file < 0) return;
  unlink(kJournalFile);
  close(s_file);
  s_file = -1;
#endif
}

void WriteCurrent() { // caller holds s_mtx
  if (!s_active) return;
  JournalRecord r;
  r.load = s_context;
  r.elapsedSec = (GetTick() - s_startTick) / 1000;
  r.errors = g_App.errors.load();
  r.epochSec = NowEpoch();
  WriteRecord(FormatJournal(r));
}
} // namespace

std::string FormatJournal(const JournalRecord &r) {
  std::string load = ToNarrow(r.load);
  for (char &c : load)
    if (c == '\n' || c == '\r') c = ' ';
  char head[160];
  snprintf(head, sizeof(head), "%s\nepoch=%" PRIu64 "\nelapsed=%" PRIu64 "\nerrors=%" PRIu64 "\nload=",
           kMagic, r.epochSec, r.elapsedSec, r.errors);
  std::string text = head;
  size_t room = JOURNAL_BYTES - text.size() - 1;
  if (load.size() > room) {
    while (room > 0 && ((unsigned char)load[room] & 0xC0) == 0x80) --room; // whole characters
    load.resize(room);
  }
  text += load + "\n";
  text.resize(JOURNAL_BYTES, ' ');
  return text;
}

std::optional<JournalRecord> ParseJournal(const std::string &text) {
  std::istringstream in(text);
  std::string line;
  if (!std::getline(in, line) || line != kMagic) return std::nullopt;
  JournalRecord r;
  int seen = 0;
  while (std::getline(in, line)) {
    const size_t eq = line.find('=');
    if (eq == std::string::npos) continue;
    const std::string key = line.substr(0, eq), value = line.substr(eq + 1);
    if (key == "load") {
      r.load = ToWide(value);
      seen |= 1;
      continue;
    }
    uint64_t v = 0;
    if (value.empty() || value.size() > 19) return std::nullopt;
    for (char c : value) {
      if (c < '0' || c > '9') return std::nullopt;
      v = v * 10 + (uint64_t)(c - '0');
    }
    if (key == "epoch") r.epochSec = v, seen |= 2;
    else if (key == "elapsed") r.elapsedSec = v, seen |= 4;
    else if (key == "errors") r.errors = v, seen |= 8;
  }
  return seen == 15 ? std::optional<JournalRecord>(r) : std::nullopt;
}

std::wstring DescribeUnfinishedRun(const JournalRecord &r, uint64_t bootEpochSec) {
  // Clock corrections move the computed start time by a few seconds.
  const bool restarted = bootEpochSec && bootEpochSec + 5 > r.epochSec;
  return std::wstring(L"The last run was never stopped: ") +
         (restarted ? L"the computer restarted while it was running"
                    : L"the program ended while it was running") +
         L", " + FmtTime(r.elapsedSec) + L" into the run, during: " + r.load + L" (errors by then: " +
         std::to_wstring(r.errors) + L"). " +
         (restarted ? L"Unless you restarted it yourself, a freeze or sudden restart under load means "
                      L"the system is unstable."
                    : L"Unless you closed it yourself, the system may be unstable.");
}

void JournalCheckPreviousRun() {
  std::lock_guard<std::mutex> lk(s_mtx);
  if (s_active) return;
  std::ifstream probe(kJournalFile, std::ios::binary);
  if (!probe.is_open()) return; // the normal case: nothing left behind
  std::string text(JOURNAL_BYTES, '\0');
  probe.read(text.data(), (std::streamsize)text.size());
  text.resize((size_t)std::max<std::streamsize>(0, probe.gcount()));
  probe.close();
  if (!OpenLocked()) return; // another instance is running
  const auto record = ParseJournal(text);
  DeleteOpenFile();
  if (!record) return;
  s_notice = DescribeUnfinishedRun(*record, BootEpoch());
  std::remove("ShaderStress-previous.log");
  if (std::rename("ShaderStress.log", "ShaderStress-previous.log") == 0)
    s_notice += L" Its log was kept as ShaderStress-previous.log.";
}

std::wstring PreviousRunNotice() {
  std::lock_guard<std::mutex> lk(s_mtx);
  return s_notice;
}

void JournalBegin() {
  bool opened = true;
  {
    std::lock_guard<std::mutex> lk(s_mtx);
    s_notice.clear();
    s_startTick = GetTick();
    if (!s_active) opened = OpenLocked();
    s_active = true;
    s_context = GetModeName(g_App.mode.load());
    snprintf(s_crashContext, sizeof(s_crashContext), "%s", ToNarrow(s_context).c_str());
    WriteCurrent();
  }
  if (!opened)
    g_App.Log(L"Run journal: not written (folder not writable or used by another instance); a freeze or "
              L"restart will not be reported at the next start");
}

void JournalEnd() {
  std::lock_guard<std::mutex> lk(s_mtx);
  if (!s_active) return;
  s_active = false;
  s_context.clear();
  snprintf(s_crashContext, sizeof(s_crashContext), "no run");
  DeleteOpenFile();
}

void RunContextSet(const std::wstring &detail) {
  std::lock_guard<std::mutex> lk(s_mtx);
  s_context = GetModeName(g_App.mode.load()) + (detail.empty() ? L"" : L", " + detail);
  snprintf(s_crashContext, sizeof(s_crashContext), "%s", ToNarrow(s_context).c_str());
  WriteCurrent();
}

std::wstring RunContextText() {
  std::lock_guard<std::mutex> lk(s_mtx);
  return s_context;
}

const char *RunContextForCrash() { return s_crashContext; }

void JournalDropForCrash() {
  // No lock: the crashed thread may hold it. The handle is only closed here or
  // by the run's end, and the process is about to exit.
  DeleteOpenFile();
}
