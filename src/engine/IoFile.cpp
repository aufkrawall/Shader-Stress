// IoFile.cpp - Contents and location of the storage tester's file: the tagged
// pattern blocks (pure functions, unit tested) and the folder it is created in.
#include "engine/AuxStress.h"
#include <set>

#if !defined(PLATFORM_WINDOWS)
#include <cerrno>
#include <csignal>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {
inline uint64_t IoWord(uint64_t block, size_t word, uint64_t seed) {
  return PatternWord(block * (IO_BLOCK_SIZE / 8) + word, seed);
}

std::mutex &IoDirMutex() {
  static std::mutex m;
  return m;
}
std::wstring &IoDirStorage() {
  static std::wstring dir;
  return dir;
}
} // namespace

void FillIoChunk(uint64_t *p, uint64_t firstBlock, size_t blocks, uint64_t seed) {
  for (size_t b = 0; b < blocks; ++b)
    for (size_t w = 0; w < IO_BLOCK_SIZE / 8; ++w)
      p[b * (IO_BLOCK_SIZE / 8) + w] = IoWord(firstBlock + b, w, seed);
}

size_t VerifyIoChunk(const uint64_t *p, uint64_t firstBlock, size_t blocks, uint64_t seed,
                     PatternError &first) {
  size_t bad = 0;
  for (size_t b = 0; b < blocks; ++b) {
    for (size_t w = 0; w < IO_BLOCK_SIZE / 8; ++w) {
      uint64_t got = p[b * (IO_BLOCK_SIZE / 8) + w];
      uint64_t exp = IoWord(firstBlock + b, w, seed);
      if (got != exp) [[unlikely]] {
        if (bad == 0)
          first = PatternError{(firstBlock + b) * IO_BLOCK_SIZE + w * 8, exp, got};
        ++bad;
      }
    }
  }
  return bad;
}

uint64_t IoGenerationSeed(uint64_t seed, uint16_t gen) { return seed ^ ((uint64_t)gen * GOLDEN_RATIO); }

void SetIoDirectory(const std::wstring &dir) {
  std::lock_guard<std::mutex> lk(IoDirMutex());
  IoDirStorage() = dir;
}

std::wstring IoDirectory() {
  std::lock_guard<std::mutex> lk(IoDirMutex());
  return IoDirStorage();
}

bool IsUsableIoDirectory(const std::wstring &dir) {
  if (dir.empty()) return false;
#ifdef PLATFORM_WINDOWS
  const DWORD a = GetFileAttributesW(dir.c_str());
  return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
#else
  struct stat st{};
  return stat(ToNarrow(dir).c_str(), &st) == 0 && S_ISDIR(st.st_mode) &&
         access(ToNarrow(dir).c_str(), W_OK) == 0;
#endif
}

namespace {
// Folder of the storage tester's file, ending with a separator.
std::wstring IoFolder() {
  std::wstring base = IoDirectory();
#ifdef PLATFORM_WINDOWS
  if (base.empty()) {
    wchar_t dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    base = (n > 0 && n < MAX_PATH) ? std::wstring(dir) : std::wstring(L".\\");
  }
  if (base.back() != L'\\' && base.back() != L'/') base += L'\\';
#else
  if (base.empty()) {
    const char *env = getenv("TMPDIR");
    base = ToWide((env && *env) ? env : (access("/var/tmp", W_OK) == 0 ? "/var/tmp" : "/tmp"));
  }
  if (base.back() != L'/') base += L'/';
#endif
  return base;
}

uint64_t ThisProcess() {
#ifdef PLATFORM_WINDOWS
  return GetCurrentProcessId();
#else
  return (uint64_t)getpid();
#endif
}

std::mutex s_ownMtx;
std::set<std::wstring> s_ownFiles; // names without the folder, which can be spelled in several ways

std::wstring FileName(const std::wstring &path) { return path.substr(path.find_last_of(L"\\/") + 1); }

// Another process; in doubt true.
bool StillRuns(uint64_t pid) {
#ifdef PLATFORM_WINDOWS
  if (pid > UINT32_MAX) return false;
  const HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
  if (!process) return GetLastError() != ERROR_INVALID_PARAMETER; // no such process
  const bool runs = WaitForSingleObject(process, 0) != WAIT_OBJECT_0;
  CloseHandle(process);
  return runs;
#else
  if (pid > INT32_MAX) return false; // not a process id (kill would take it for a group)
  return kill((pid_t)pid, 0) == 0 || errno != ESRCH;
#endif
}
} // namespace

std::wstring IoTempFilePath(const wchar_t *tag) {
  return IoFolder() + L"ShaderStress_" + tag + L"_" + std::to_wstring(ThisProcess()) + L".tmp";
}

uint64_t IoFileOwner(const std::wstring &name) {
  const std::wstring head = L"ShaderStress_io_", tail = L".tmp";
  if (name.size() <= head.size() + tail.size() || name.compare(0, head.size(), head) != 0 ||
      name.compare(name.size() - tail.size(), tail.size(), tail) != 0)
    return 0;
  std::wstring id = name.substr(head.size(), name.size() - head.size() - tail.size());
  const size_t split = id.find(L'_');
  if (split != std::wstring::npos) { // worker number first
    if (split == 0 || id.find_first_not_of(L"0123456789") != split) return 0;
    id = id.substr(split + 1);
  }
  if (id.empty() || id.size() > 18 || id.find_first_not_of(L"0123456789") != std::wstring::npos) return 0;
  return std::stoull(id);
}

int RemoveLeftoverIoFiles() {
  const std::wstring folder = IoFolder();
  std::vector<std::wstring> names;
#ifdef PLATFORM_WINDOWS
  WIN32_FIND_DATAW found;
  const HANDLE search = FindFirstFileW((folder + L"ShaderStress_io_*.tmp").c_str(), &found);
  if (search == INVALID_HANDLE_VALUE) return 0;
  do {
    if (!(found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) names.push_back(found.cFileName);
  } while (FindNextFileW(search, &found));
  FindClose(search);
#else
  DIR *dir = opendir(ToNarrow(folder).c_str());
  if (!dir) return 0;
  while (const dirent *entry = readdir(dir)) names.push_back(ToWide(entry->d_name));
  closedir(dir);
#endif
  int removed = 0;
  for (const std::wstring &name : names) {
    const uint64_t owner = IoFileOwner(name);
    std::lock_guard<std::mutex> lk(s_ownMtx); // the streamer cannot create it in between
    if (!owner || (owner == ThisProcess() ? s_ownFiles.count(name) != 0 : StillRuns(owner))) continue;
#ifdef PLATFORM_WINDOWS
    const bool gone = DeleteFileW((folder + name).c_str()) != FALSE;
#else
    const bool gone = unlink(ToNarrow(folder + name).c_str()) == 0;
#endif
    removed += gone;
    g_App.Log(L"Storage test file of an earlier run that never ended: " + name + (gone ? L" deleted" : L" could not be deleted"));
  }
  return removed;
}

void CleanIoFolderOnce() {
  static std::mutex mtx;
  static std::set<std::wstring> cleaned;
  {
    std::lock_guard<std::mutex> lk(mtx);
    if (!cleaned.insert(IoDirectory()).second) return;
  }
  RemoveLeftoverIoFiles();
}

void MarkIoFile(const std::wstring &path, bool inUse) {
  std::lock_guard<std::mutex> lk(s_ownMtx);
  if (inUse) s_ownFiles.insert(FileName(path));
  else s_ownFiles.erase(FileName(path));
}
