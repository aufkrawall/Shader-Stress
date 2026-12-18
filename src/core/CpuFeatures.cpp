// CpuFeatures.cpp - CPU detection for x86 and ARM64
#include "core/Common.h"
#include <cstring>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) ||             \
    defined(_M_IX86)
// MSVC exposes CPUID through integer arrays rather than <cpuid.h> helpers.
static bool GetCpuidCount(unsigned leaf, unsigned subleaf, unsigned *eax,
                          unsigned *ebx, unsigned *ecx, unsigned *edx) {
#if defined(_MSC_VER)
  int r[4];
  __cpuidex(r, (int)(leaf & 0x80000000u), 0);
  if ((unsigned)r[0] < leaf) return false;
  __cpuidex(r, (int)leaf, (int)subleaf);
  *eax = (unsigned)r[0]; *ebx = (unsigned)r[1];
  *ecx = (unsigned)r[2]; *edx = (unsigned)r[3];
  return true;
#else
  return __get_cpuid_count(leaf, subleaf, eax, ebx, ecx, edx) != 0;
#endif
}
static bool GetCpuid(unsigned leaf, unsigned *eax, unsigned *ebx,
                     unsigned *ecx, unsigned *edx) {
  return GetCpuidCount(leaf, 0, eax, ebx, ecx, edx);
}

// Helper with target attribute for safe XGETBV
#if defined(_MSC_VER)
static unsigned long long safe_xgetbv(unsigned int index) {
  return _xgetbv(index);
}
#elif defined(__clang__) || defined(__GNUC__)
__attribute__((target("xsave"))) static unsigned long long
safe_xgetbv(unsigned int index) {
  return _xgetbv(index);
}
#else
static unsigned long long safe_xgetbv(unsigned int index) {
  return _xgetbv(index);
}
#endif
#endif

std::wstring GetCpuBrand() {
#if defined(_M_ARM64) || defined(__aarch64__)
  return L"ARM64 Processor";
#elif defined(__x86_64__) || defined(_M_X64) || defined(__i386__) ||           \
    defined(_M_IX86)
  unsigned int eax, ebx, ecx, edx;
  char brand[48] = {0};

  if (GetCpuid(0x80000000, &eax, &ebx, &ecx, &edx) && eax >= 0x80000004) {
    unsigned int buf[12];
    GetCpuid(0x80000002, &buf[0], &buf[1], &buf[2], &buf[3]);
    GetCpuid(0x80000003, &buf[4], &buf[5], &buf[6], &buf[7]);
    GetCpuid(0x80000004, &buf[8], &buf[9], &buf[10], &buf[11]);
    std::memcpy(&brand[0], buf, sizeof(buf));
  }

  std::string s(brand);
  s.erase(std::unique(s.begin(), s.end(),
                      [](char a, char b) { return a == ' ' && b == ' '; }),
          s.end());
  while (!s.empty() && s.front() == ' ')
    s.erase(0, 1);
  while (!s.empty() && (s.back() == ' '))
    s.pop_back();
  if (s.empty())
    return L"Unknown CPU";
  return std::wstring(s.begin(), s.end());
#else
  return L"Unknown Processor";
#endif
}

CpuFeatures GetCpuInfo() {
  CpuFeatures f;
  f.brand = GetCpuBrand();
  f.hasAVX2 = false;
  f.hasAVX512F = false;
  f.hasFMA = false;
  f.isHybrid = false;
  f.family = 0;
  f.model = 0;
  f.name = L"Scalar";

#if defined(_M_ARM64) || defined(__aarch64__)
  f.hasFMA = true;
  f.name = L"ARM64";
#elif defined(__x86_64__) || defined(_M_X64) || defined(__i386__) ||           \
    defined(_M_IX86)
  unsigned int eax, ebx, ecx, edx;

  if (!GetCpuid(0, &eax, &ebx, &ecx, &edx))
    return f;

  unsigned int maxFunc = eax;

  // Detect CPU family and model for tuning
  // Decode family/model from CPUID leaf 1 signature (EAX).
  // This follows Intel/AMD architectural encoding and avoids vendor-string
  // dependency mistakes.
  if (maxFunc >= 1) {
    GetCpuid(1, &eax, &ebx, &ecx, &edx);
    const unsigned int signature = eax;
    const unsigned int baseFamily = (signature >> 8) & 0xF;
    const unsigned int baseModel = (signature >> 4) & 0xF;
    const unsigned int extFamily = (signature >> 20) & 0xFF;
    const unsigned int extModel = (signature >> 16) & 0xF;
    f.family =
        (baseFamily == 0xF) ? (int)(baseFamily + extFamily) : (int)baseFamily;
    f.model = (int)baseModel;
    if (baseFamily == 0x6 || baseFamily == 0xF)
      f.model |= (int)(extModel << 4);
    
    f.hasFMA = (ecx & (1 << 12)) != 0;
    const bool popcnt = (ecx & (1 << 23)) != 0; // simd-mix; only VMs can hide it on an AVX2 CPU
    bool osxsave = (ecx & (1 << 27)) != 0;
    bool cpuAVX = (ecx & (1 << 28)) != 0;

    if (osxsave && cpuAVX) {
      unsigned long long xcr0 = safe_xgetbv(0);

      if ((xcr0 & 0x6) == 0x6) {
        if (maxFunc >= 7) {
          GetCpuidCount(7, 0, &eax, &ebx, &ecx, &edx);
          f.hasAVX2 = popcnt && (ebx & (1 << 5)) != 0;
          f.hasAVX512F = (ebx & (1 << 16)) != 0;
          f.isHybrid = (edx & (1 << 15)) != 0;

          if (f.hasAVX512F && (xcr0 & 0xE0) != 0xE0)
            f.hasAVX512F = false;
        }
      }
    }

    // Hybrid flag only; P/E-core enumeration lives in Topology.cpp.
  }

  if (f.hasAVX512F)
    f.name = L"AVX-512";
  else if (f.hasAVX2 && f.hasFMA)
    f.name = L"AVX2";
  else if (f.hasFMA)
    f.name = L"FMA";
  else
    f.name = L"Scalar";
#endif
  return f;
}
