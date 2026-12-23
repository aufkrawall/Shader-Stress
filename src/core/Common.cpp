// Common.cpp - Global variable definitions and utility function implementations
#include "core/Common.h"
#include "workloads/Workloads.h"
#include <cstdarg>

#define APP_VERSION_WIDEN_INNER(x) L##x
#define APP_VERSION_WIDEN(x) APP_VERSION_WIDEN_INNER(x)

#ifndef APP_VERSION_TEXT
#define APP_VERSION_TEXT "3.6.0"
#endif

const std::wstring APP_VERSION = APP_VERSION_WIDEN(APP_VERSION_TEXT);

// --- Global Variables ---
CpuFeatures g_Cpu;
bool g_ForceNoAVX512 = false;
bool g_ForceNoAVX2 = false;

RunOptions g_RunOpts;
StressConfig g_ActiveConfig;
std::mutex g_ConfigMtx;
std::atomic<uint64_t> g_ConfigVersion{0};
std::mutex g_StateMtx;

GoldenValues g_Golden;

AppState g_App;
HWND g_MainWindow = nullptr;
float g_Scale = 1.0f;

std::vector<std::unique_ptr<Worker>> g_Workers;
std::vector<std::unique_ptr<ThreadWrapper>> g_Threads;
std::unique_ptr<ThreadWrapper> g_DynThread, g_WdThread;

// --- Utility Functions ---
std::wstring FmtNum(uint64_t v) {
  if (v < 1000)
    return std::to_wstring(v);
  wchar_t buf[64];
  double n = (double)v;
  const wchar_t *suffix = L"";
  if (v >= 1000000000ull) {
    n /= 1000000000.0;
    suffix = L"B";
  } else if (v >= 1000000) {
    n /= 1000000.0;
    suffix = L"M";
  } else {
    n /= 1000.0;
    suffix = L"k";
  }
#ifdef _WIN32
  _snwprintf_s(buf, _TRUNCATE, L"%.1f%s", n, suffix);
#else
  swprintf(buf, 64, L"%.1f%s", n, suffix);
#endif
  std::wstring res(buf);
  std::replace(res.begin(), res.end(), L',', L'.');
  return res;
}

std::wstring Fmt(const char *fmt, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0) return std::wstring();
  size_t len = std::min<size_t>((size_t)n, sizeof(buf) - 1);
  return std::wstring(buf, buf + len);
}

std::wstring FmtBytes(uint64_t bytes) {
  const double v = (double)bytes;
  if (bytes >= (1ull << 40)) return Fmt("%.2f TiB", v / (double)(1ull << 40));
  if (bytes >= (1ull << 30)) return Fmt("%.2f GiB", v / (double)(1ull << 30));
  if (bytes >= (1ull << 20)) return Fmt("%.1f MiB", v / (double)(1ull << 20));
  if (bytes >= (1ull << 10)) return Fmt("%.1f KiB", v / (double)(1ull << 10));
  return std::to_wstring(bytes) + L" B";
}

std::wstring FmtHex64(uint64_t v) {
  return Fmt("0x%016llx", (unsigned long long)v);
}

std::wstring FmtFixed(double v, int decimals) {
  std::wostringstream o;
  o.imbue(std::locale::classic());
  o << std::fixed << std::setprecision(decimals) << v;
  return o.str();
}

std::wstring GetModeName(int mode) {
  switch (mode) {
  case MODE_BENCHMARK: return L"Benchmark";
  case MODE_STEADY: return L"Steady";
  case MODE_CORE_CYCLE: return L"Core Cycle";
  case MODE_DECOMPRESS: return L"Decompression";
  case MODE_COMPILE: return L"Shader compilation";
  case MODE_STORAGE: return L"I/O stress";
  case MODE_RAM: return L"RAM stress";
  case MODE_DYNAMIC:
  default: return L"Dynamic";
  }
}

std::wstring FmtTime(uint64_t s) {
  std::wstringstream ss;
  ss << std::setfill(L'0') << std::setw(2) << (s / 3600) << L":" << std::setw(2)
     << ((s % 3600) / 60) << L":" << std::setw(2) << (s % 60);
  return ss.str();
}

std::wstring GetArchName() {
#if defined(_M_ARM64) || defined(__aarch64__)
  return L"ARM64";
#elif defined(_M_AMD64) || defined(__x86_64__)
  return L"x64";
#elif defined(_M_IX86) || defined(__i386__)
  return L"x86";
#else
  return L"Unknown";
#endif
}

static bool HasUsableAVX2() {
  return g_Cpu.hasAVX2 && g_Cpu.hasFMA && !g_ForceNoAVX2;
}

static bool HasUsableAVX512() { return g_Cpu.hasAVX512F && !g_ForceNoAVX512; }

WorkloadType NormalizeWorkloadSelection(WorkloadType requested) {
  switch (requested) {
  case WL_AUTO:
  case WL_SCALAR:
  case WL_SCALAR_SIM:
    return requested;
  case WL_AVX512:
    if (HasUsableAVX512())
      return WL_AVX512;
    if (HasUsableAVX2())
      return WL_AVX2;
    return WL_SCALAR;
  case WL_AVX2:
    return HasUsableAVX2() ? WL_AVX2 : WL_SCALAR;
  case WL_SIMD_MIX:
    return HasUsableAVX2() ? WL_SIMD_MIX : WL_SCALAR;
  default:
    return WL_SCALAR;
  }
}

WorkloadType ResolveSelectedWorkload(int workloadSel) {
  WorkloadType requested =
      NormalizeWorkloadSelection((WorkloadType)workloadSel);
  if (requested == WL_AUTO) {
    if (HasUsableAVX512())
      return WL_AVX512;
    if (HasUsableAVX2())
      return WL_AVX2;
    return WL_SCALAR;
  }
  return requested;
}

std::wstring GetResolvedISAName(int workloadSel) {
  WorkloadType type = ResolveSelectedWorkload(workloadSel);

  switch (type) {
  case WL_SCALAR:
#if defined(_M_ARM64) || defined(__aarch64__)
    return L"NEON (Synthetic)";
#else
    return L"SSE2 (Synthetic)";
#endif
  case WL_AVX2:
    return L"AVX2";
  case WL_AVX512:
    return L"AVX-512";
  case WL_SIMD_MIX:
    return L"Mixed SIMD (float32 + integer)";
  case WL_SCALAR_SIM:
#ifdef SHADERSTRESS_REALISTIC_V3
    return L"Realistic Compiler Sim V3 (comparison)";
#else
    return L"Realistic Compiler Sim";
#endif
  default:
    return L"Unknown";
  }
}

// UTF-8 <-> wide (UTF-16 on Windows, UTF-32 elsewhere); the console runs in
// UTF-8. Malformed input becomes U+FFFD instead of being truncated per byte.
namespace {
void AppendWide(std::wstring &out, uint32_t cp) {
  if constexpr (sizeof(wchar_t) == 2) {
    if (cp < 0x10000) {
      out += (wchar_t)cp;
      return;
    }
    cp -= 0x10000;
    out += (wchar_t)(0xD800 + (cp >> 10));
    out += (wchar_t)(0xDC00 + (cp & 0x3FF));
  } else {
    out += (wchar_t)cp;
  }
}
} // namespace

std::wstring ToWide(const std::string &value) {
  std::wstring out;
  out.reserve(value.size());
  for (size_t i = 0; i < value.size();) {
    const uint32_t lead = (unsigned char)value[i];
    const size_t len = lead < 0x80 ? 1 : lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 0;
    uint32_t cp = len == 1 ? lead : len == 2 ? lead & 0x1F : len == 3 ? lead & 0x0F : lead & 0x07;
    bool ok = len != 0 && i + len <= value.size();
    for (size_t k = 1; ok && k < len; ++k) {
      const uint32_t c = (unsigned char)value[i + k];
      ok = (c & 0xC0) == 0x80;
      cp = (cp << 6) | (c & 0x3F);
    }
    static constexpr uint32_t kMinForLen[5] = {0, 0, 0x80, 0x800, 0x10000};
    ok = ok && cp >= kMinForLen[len] && cp <= 0x10FFFF && (cp < 0xD800 || cp > 0xDFFF);
    AppendWide(out, ok ? cp : 0xFFFD);
    i += ok ? len : 1;
  }
  return out;
}

std::string ToNarrow(const std::wstring &value) {
  std::string out;
  out.reserve(value.size());
  for (size_t i = 0; i < value.size(); ++i) {
    uint32_t cp = (uint32_t)value[i];
    if constexpr (sizeof(wchar_t) == 2) {
      cp &= 0xFFFF;
      const uint32_t lo = i + 1 < value.size() ? (uint32_t)value[i + 1] & 0xFFFF : 0;
      if (cp >= 0xD800 && cp <= 0xDBFF && lo >= 0xDC00 && lo <= 0xDFFF) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        ++i;
      }
    }
    if ((cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) cp = 0xFFFD;
    if (cp < 0x80) {
      out += (char)cp;
    } else if (cp < 0x800) {
      out += (char)(0xC0 | (cp >> 6));
      out += (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
      out += (char)(0xE0 | (cp >> 12));
      out += (char)(0x80 | ((cp >> 6) & 0x3F));
      out += (char)(0x80 | (cp & 0x3F));
    } else {
      out += (char)(0xF0 | (cp >> 18));
      out += (char)(0x80 | ((cp >> 12) & 0x3F));
      out += (char)(0x80 | ((cp >> 6) & 0x3F));
      out += (char)(0x80 | (cp & 0x3F));
    }
  }
  return out;
}

// Helper for logging
static std::string ToLogStr(const std::wstring &w) {
  if (w.empty())
    return "";
#ifdef PLATFORM_WINDOWS
  int size = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr,
                                 0, nullptr, nullptr);
  std::string s(size, 0);
  WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], size, nullptr,
                      nullptr);
  return s;
#else
  // Use std::wcstombs with locale for proper UTF-8 conversion
  // Fallback to lossy ASCII-only if locale doesn't support it
  // Note: setlocale is called once at startup; not repeated here (thread safety)
  const wchar_t* wstr = w.c_str();
  size_t len = std::wcstombs(nullptr, wstr, 0);
  if (len != static_cast<size_t>(-1) && len > 0) {
    std::string s(len, 0);
    std::wcstombs(&s[0], wstr, len);
    return s;
  }
  // Fallback: lossy ASCII-only conversion
  std::string s;
  s.reserve(w.size());
  for (wchar_t c : w) {
    if (c < 128)
      s.push_back(static_cast<char>(c));
    else
      s.push_back('?');
  }
  return s;
#endif
}

// --- AppState Methods ---
// Logs with timestamp to both valid outputs and history
void AppState::Log(const std::wstring &msg) {
  auto now = std::chrono::system_clock::now();
  auto time = std::chrono::system_clock::to_time_t(now);
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()) %
            1000;
  std::tm tm_buf;
#ifdef PLATFORM_WINDOWS
  localtime_s(&tm_buf, &time);
#else
  localtime_r(&time, &tm_buf);
#endif

  std::wstringstream ss;
  ss << L"[" << std::setfill(L'0') << std::setw(2) << tm_buf.tm_hour << L":"
     << std::setw(2) << tm_buf.tm_min << L":" << std::setw(2) << tm_buf.tm_sec
     << L"." << std::setw(3) << ms.count() << L"] " << msg;

  std::wstring fullMsg = ss.str();

  // Send to history (for clipboard) - uses deque for O(1) push/pop
  {
    std::lock_guard<std::mutex> lk(historyMtx);
    logHistory.push_back(fullMsg);
    while (logHistory.size() > MAX_LOG_HISTORY)
      logHistory.pop_front();
  }

  // Send to file/console
  std::lock_guard<std::mutex> lk(logMtx);
  if (log.is_open()) {
    log << ToLogStr(fullMsg) << std::endl;
  }
}

void AppState::LogRaw(const std::wstring &msg) {
  {
    std::lock_guard<std::mutex> lk(historyMtx);
    logHistory.push_back(msg);
    while (logHistory.size() > MAX_LOG_HISTORY)
      logHistory.pop_front();
  }
  std::lock_guard<std::mutex> lk(logMtx);
  if (log.is_open()) {
    log << ToLogStr(msg) << std::endl;
  }
}

void AppState::SetBenchHash(const std::wstring &hash) {
  std::lock_guard<std::mutex> lk(historyMtx);
  benchHash = hash;
}

std::wstring AppState::GetBenchHash() const {
  std::lock_guard<std::mutex> lk(historyMtx);
  return benchHash;
}

std::vector<std::wstring> AppState::GetLogHistorySnapshot() const {
  std::lock_guard<std::mutex> lk(historyMtx);
  return std::vector<std::wstring>(logHistory.begin(), logHistory.end());
}

void DetectBestConfig() {
  StressConfig heavyCfg;
  heavyCfg.fma_intensity = 8;
  heavyCfg.int_intensity = 2;
  heavyCfg.div_intensity = 1;
  heavyCfg.bit_intensity = 0;
  heavyCfg.branch_intensity = 0;
  heavyCfg.int_simd_intensity = 0;
  heavyCfg.mem_pressure = 0;
  heavyCfg.shuffle_freq = 8;
  heavyCfg.cache_stride = 32768;
  heavyCfg.name = L"Math Heavy (AVX2/512)";
  std::lock_guard<std::mutex> lk(g_ConfigMtx);
  g_ActiveConfig = heavyCfg;

  // Log the actual selected mode and ISA
  std::wstring modeName = GetModeName(g_App.mode.load());
  std::wstring isaName = GetResolvedISAName(g_App.selectedWorkload.load());
  g_App.Log(L"Config auto-selected: " + modeName + L" (" + isaName + L")");
}

// --- Golden Value Initialization ---
StressConfig GetVerifyConfig() {
  StressConfig cfg;
  cfg.fma_intensity = 8;
  cfg.int_intensity = 2;
  cfg.div_intensity = 1;
  return cfg;
}

GoldenInput GoldenInputFor(int type) {
  if (type == WL_SCALAR_SIM) return GoldenInput{SIM_GOLDEN_SEED, SIM_GOLDEN_COMPLEXITY};
  return GoldenInput{42, VERIFY_COMPLEXITY};
}

uint64_t KnownGoldenValue(int type) {
#if (defined(__x86_64__) || defined(_M_X64)) && !defined(SIMV5_PROBE_PHASE)
  constexpr bool defaultKernels = DEFAULT_SYNTH_KERNELS;
  switch (type) {
#if !defined(PLATFORM_MACOS) // no AVX-512 kernel there
  case WL_AVX512: return defaultKernels ? GOLDEN_AVX512 : 0;
#endif
  case WL_SCALAR: return defaultKernels ? 0x93b76b8c19837de7ull : 0;
  case WL_AVX2: return defaultKernels ? 0x658323a86c4d6bbdull : 0;
  case WL_SIMD_MIX: return defaultKernels && SIMD_MIX_BLOCKS == 300 ? 0x5f3469d03e9ec0d7ull : 0;
  case WL_SCALAR_SIM: return REALISTIC_V5_ACTIVE ? 0xe560917093a72630ull : 0;
  default: return 0;
  }
#elif defined(__aarch64__) || defined(_M_ARM64)
  return type == WL_SCALAR && DEFAULT_SYNTH_KERNELS ? GOLDEN_NEON : 0;
#else
  (void)type;
  return 0;
#endif
}

void InitGoldenValues() {
  // Computed through the same entry point the workers use (one compiled body ->
  // bit-identical results), then compared with the known values: a CPU that is
  // already wrong here would otherwise set a wrong reference for the whole run.
  g_Golden.startupFault.clear();
  std::wstring line;
  for (int type : {(int)WL_SCALAR, (int)WL_SCALAR_SIM, (int)WL_AVX2, (int)WL_AVX512, (int)WL_SIMD_MIX}) {
    if (((type == WL_AVX2 || type == WL_SIMD_MIX) && !HasUsableAVX2()) || (type == WL_AVX512 && !HasUsableAVX512())) continue;
    const GoldenInput in = GoldenInputFor(type);
    const uint64_t got = RunComputeWorkload((WorkloadType)type, in.seed, in.complexity);
    const uint64_t known = KnownGoldenValue(type);
    g_Golden.values[type] = known ? known : got;
    const std::wstring name = ToWide(WorkloadCliName(type));
    line += (line.empty() ? L"" : L", ") + name + L" " + FmtHex64(got) + (known == got ? L" (known)" : L"");
    if (known && got != known)
      g_Golden.startupFault += (g_Golden.startupFault.empty() ? L"" : L", ") + name + L": expected " +
                               FmtHex64(known) + L", got " + FmtHex64(got);
  }
  g_App.Log(L"Golden values: " + line);

  // Release fence: ensures all golden value writes are visible to any thread
  // that observes initialized == true (paired with acquire fence in RunCompilerLogic).
  std::atomic_thread_fence(std::memory_order_release);
  g_Golden.initialized = true;
}
