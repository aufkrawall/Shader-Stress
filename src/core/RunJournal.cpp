// RunJournal.cpp - Run context and the on-disk record of an active run.
#include "core/RunJournal.h"
#include "core/WheaMonitor.h"
#include <cinttypes>
#include <cstring>
#ifndef PLATFORM_WINDOWS
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#endif

namespace {
constexpr const char *kJournalFile = "ShaderStress-running.txt";
constexpr const char *kMagic = "ShaderStress run in progress";

std::mutex s_mtx; // guards everything below, except where the crash path reads
std::wstring s_context;
uint64_t s_startTick = 0;
uint64_t s_writtenTick = 0, s_writtenErrors = 0; // last entry
bool s_active = false;
std::wstring s_notice;
// The crash path reads the text without a lock while other threads still run:
// a new text goes to the other buffer before the index moves.
char s_crashContext[2][256] = {"no run", ""};
std::atomic<int> s_crashContextAt{0};
// Whoever takes the handle out (exchange) ends the journal: the end of the run
// or the crash path, never both.
#ifdef PLATFORM_WINDOWS
using JournalFile = HANDLE;
const JournalFile kNoFile = INVALID_HANDLE_VALUE;
#else
using JournalFile = int;
constexpr JournalFile kNoFile = -1;
#endif
std::atomic<JournalFile> s_file{kNoFile};

void SetCrashContext(const std::string &text) { // caller holds s_mtx
  const int next = 1 - s_crashContextAt.load(std::memory_order_relaxed);
  snprintf(s_crashContext[next], sizeof(s_crashContext[next]), "%s", text.c_str());
  s_crashContextAt.store(next, std::memory_order_release);
}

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

// Opens the journal for this process alone; false if another running instance
// holds it or the folder is not writable. `create` false: only an existing file.
bool OpenLocked(bool create) {
#ifdef PLATFORM_WINDOWS
  s_file = CreateFileA(kJournalFile, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, nullptr,
                       create ? OPEN_ALWAYS : OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
  return s_file != kNoFile;
#else
  for (;;) {
    const int fd = open(kJournalFile, O_RDWR | (create ? O_CREAT : 0), 0644);
    if (fd < 0) return false;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
      close(fd);
      return false;
    }
    // The previous owner may have deleted the file between open and lock: the
    // lock then belongs to a file without a name. Look again.
    struct stat mine{}, named{};
    if (fstat(fd, &mine) == 0 && stat(kJournalFile, &named) == 0 && mine.st_ino == named.st_ino &&
        mine.st_dev == named.st_dev) {
      s_file = fd;
      return true;
    }
    close(fd);
  }
#endif
}

void WriteRecord(const std::string &text) {
  const JournalFile file = s_file;
  if (file == kNoFile) return;
#ifdef PLATFORM_WINDOWS
  OVERLAPPED at{}; // offset 0
  DWORD done = 0;
  if (WriteFile(file, text.data(), (DWORD)text.size(), &done, &at)) FlushFileBuffers(file);
#else
  if (pwrite(file, text.data(), text.size(), 0) == (ssize_t)text.size()) fsync(file);
#endif
}

std::string ReadRecord() {
  std::string text(JOURNAL_BYTES, '\0');
#ifdef PLATFORM_WINDOWS
  OVERLAPPED at{};
  DWORD done = 0;
  if (!ReadFile(s_file, text.data(), (DWORD)text.size(), &done, &at)) done = 0;
  text.resize(done);
#else
  text.resize((size_t)std::max<ssize_t>(0, pread(s_file, text.data(), text.size(), 0)));
#endif
  return text;
}

// Deletes the file through the open handle (the lock never has a gap). The
// crash path keeps the handle open: another thread may be writing to it, and the
// system closes it in a moment.
void DeleteOpenFile(bool crash = false) {
  const JournalFile file = s_file.exchange(kNoFile);
  if (file == kNoFile) return;
#ifdef PLATFORM_WINDOWS
  FILE_DISPOSITION_INFO gone{};
  gone.DeleteFile = TRUE;
  SetFileInformationByHandle(file, FileDispositionInfo, &gone, sizeof(gone));
  if (!crash) CloseHandle(file);
#else
  unlink(kJournalFile);
  if (!crash) close(file);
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
  s_writtenTick = GetTick();
  s_writtenErrors = r.errors;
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

namespace {
constexpr const char *kLogFile = "ShaderStress.log";
constexpr const char *kKeptLogFile = "ShaderStress-previous.log";

bool KeepLog() { return KeepLogFile(kLogFile, kKeptLogFile); }

bool JournalFileExists() {
#ifdef PLATFORM_WINDOWS
  return GetFileAttributesA(kJournalFile) != INVALID_FILE_ATTRIBUTES;
#else
  return access(kJournalFile, F_OK) == 0;
#endif
}
} // namespace

bool JournalCheckPreviousRun() {
  std::lock_guard<std::mutex> lk(s_mtx);
  if (s_active) return true;
  // Lock first, then read: a record read without the lock may belong to a run
  // that ends normally right now, or be reported by another starting instance.
  if (!OpenLocked(false)) return !JournalFileExists(); // nothing left behind (normal), or in use
  const auto record = ParseJournal(ReadRecord());
  DeleteOpenFile();
  if (!record) return true;
  s_notice = DescribeUnfinishedRun(*record, BootEpoch());
  if (KeepLog()) s_notice += L" Its log was kept as ShaderStress-previous.log.";
  const std::wstring whea = DescribeWheaSince(record->epochSec - std::min(record->epochSec, record->elapsedSec));
  if (!whea.empty()) s_notice += L" " + whea;
  return true;
}

bool KeepLogFile(const char *from, const char *to) {
#ifdef PLATFORM_WINDOWS
  // Replace atomically: unlike remove()+rename(), leaves `to` intact if `from`
  // is missing or held open by another process (e.g. an idle GUI window).
  return MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING) != 0;
#else
  return std::rename(from, to) == 0;
#endif
}

bool LogHasEvidence(std::istream &log) {
  std::string line;
  while (std::getline(log, line))
    for (const char *mark : {" CPU ERROR: ", " RAM ERROR: ", " I/O ERROR: ", "[CRASH]", " WHEA: Windows reported "})
      if (line.find(mark) != std::string::npos) return true;
  return false;
}

LogPlan PrepareLog(bool alone) {
  LogPlan plan;
  if (!alone) {
    plan.file = "ShaderStress-second.log";
    plan.append = true;
    plan.note = L"Another ShaderStress runs a test in this folder and writes ShaderStress.log";
    return plan;
  }
  std::ifstream last(kLogFile, std::ios::binary);
  if (!last || !LogHasEvidence(last)) return plan;
  last.close();
  plan.append = !KeepLog();
  plan.note = plan.append ? L"The log of the last session holds errors and could not be moved: continued here"
                          : L"The log of the last session holds errors: kept as ShaderStress-previous.log";
  return plan;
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
    if (!s_active) opened = OpenLocked(true);
    s_active = true;
    s_context = GetModeName(g_App.mode.load());
    SetCrashContext(ToNarrow(s_context));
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
  SetCrashContext("no run");
  DeleteOpenFile();
}

bool JournalDue(uint64_t sinceMs, uint64_t errors, uint64_t written) {
  return sinceMs >= (errors != written ? 1000u : 10000u);
}

void JournalRefresh() {
  std::lock_guard<std::mutex> lk(s_mtx);
  if (s_active && JournalDue(GetTick() - s_writtenTick, g_App.errors.load(), s_writtenErrors)) WriteCurrent();
}

void RunContextSet(const std::wstring &detail) {
  std::lock_guard<std::mutex> lk(s_mtx);
  s_context = GetModeName(g_App.mode.load()) + (detail.empty() ? L"" : L", " + detail);
  SetCrashContext(ToNarrow(s_context));
  WriteCurrent();
}

std::wstring RunContextText() {
  std::lock_guard<std::mutex> lk(s_mtx);
  return s_context;
}

const char *RunContextForCrash() { return s_crashContext[s_crashContextAt.load(std::memory_order_acquire)]; }

void JournalDropForCrash() { DeleteOpenFile(true); } // no lock: the crashed thread may hold it
