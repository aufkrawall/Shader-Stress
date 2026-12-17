// IoFile.cpp - Contents and location of the storage tester's file: the tagged
// pattern blocks (pure functions, unit tested) and the folder it is created in.
#include "engine/AuxStress.h"

#if !defined(PLATFORM_WINDOWS)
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

std::wstring IoTempFilePath(const wchar_t *tag) {
  std::wstring base = IoDirectory();
#ifdef PLATFORM_WINDOWS
  if (base.empty()) {
    wchar_t dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    base = (n > 0 && n < MAX_PATH) ? std::wstring(dir) : std::wstring(L".\\");
  }
  if (base.back() != L'\\' && base.back() != L'/') base += L'\\';
  return base + L"ShaderStress_" + tag + L"_" + std::to_wstring(GetCurrentProcessId()) + L".tmp";
#else
  if (base.empty()) {
    const char *env = getenv("TMPDIR");
    base = ToWide((env && *env) ? env : (access("/var/tmp", W_OK) == 0 ? "/var/tmp" : "/tmp"));
  }
  if (base.back() != L'/') base += L'/';
  return base + L"ShaderStress_" + tag + L"_" + std::to_wstring((long)getpid()) + L".tmp";
#endif
}
