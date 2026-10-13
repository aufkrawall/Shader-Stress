// BenchHash.cpp - Shareable benchmark hash codes.
//
// SS4 (current, 22 Base62 chars): GUI minute rates, online score, average
// package power, complete/challenge flags, SHA-256 check bits. SS3 (legacy,
// 16 chars): minute rates only; still decoded. Both are obfuscated, not
// signed: anyone with the source can produce a valid code. Verifiable results
// are the result file's work proof (engine/WorkProof.h), not these codes.
#include "core/Common.h"
#include "core/Sha256.h"

namespace {
const wchar_t *B62 = L"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

struct u128 {
  uint64_t lo, hi;
};

// Portable FNV-1a 32-bit hash (SS3 check)
uint32_t FNV1a(const void *data, size_t len) {
  uint32_t hash = 2166136261u;
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < len; ++i) {
    hash ^= p[i];
    hash *= 16777619u;
  }
  return hash;
}

uint64_t DivMod62(u128 &n) {
  uint64_t rem = 0;
  uint32_t chunks[4];
  chunks[3] = (uint32_t)(n.hi >> 32);
  chunks[2] = (uint32_t)(n.hi);
  chunks[1] = (uint32_t)(n.lo >> 32);
  chunks[0] = (uint32_t)(n.lo);
  for (int i = 3; i >= 0; --i) {
    uint64_t cur = chunks[i] + (rem << 32);
    chunks[i] = (uint32_t)(cur / 62);
    rem = cur % 62;
  }
  n.hi = ((uint64_t)chunks[3] << 32) | chunks[2];
  n.lo = ((uint64_t)chunks[1] << 32) | chunks[0];
  return rem;
}

// n = n * 62 + add; false when the result no longer fits 128 bits.
bool MulAdd62(u128 &n, uint64_t add) {
  uint64_t carry = add;
  uint32_t chunks[4];
  chunks[0] = (uint32_t)n.lo;
  chunks[1] = (uint32_t)(n.lo >> 32);
  chunks[2] = (uint32_t)n.hi;
  chunks[3] = (uint32_t)(n.hi >> 32);
  for (int i = 0; i < 4; ++i) {
    uint64_t res = (uint64_t)chunks[i] * 62 + carry;
    chunks[i] = (uint32_t)res;
    carry = res >> 32;
  }
  n.lo = ((uint64_t)chunks[1] << 32) | chunks[0];
  n.hi = ((uint64_t)chunks[3] << 32) | chunks[2];
  return carry == 0;
}

bool DecodeBase62(const std::wstring &encoded, u128 &out) {
  out = {0, 0};
  for (wchar_t c : encoded) {
    int idx = -1;
    for (int i = 0; i < 62; ++i) {
      if (B62[i] == c) {
        idx = i;
        break;
      }
    }
    if (idx < 0 || !MulAdd62(out, (uint64_t)idx)) return false;
  }
  return true;
}

std::wstring EncodeBase62(u128 v, int digits) {
  std::wstring s((size_t)digits, L'0');
  for (int i = digits - 1; i >= 0; --i) s[(size_t)i] = B62[DivMod62(v)];
  return s;
}

// SS3: reversible XOR mixing within 92 bits (lo 64, hi 28).
const uint64_t K3_LO = 0x9E3779B97F4A7C15ull;
const uint64_t K3_HI = 0x5A3C9E7B1F4D2A6Cull & 0x0FFFFFFFull;
void Unmix3(u128 &v) {
  v.lo ^= (v.hi << 13) | (v.hi >> 15);
  v.hi ^= K3_HI;
  v.lo ^= K3_LO;
}

// SS4: three Feistel rounds of the SplitMix64 finalizer over the full 128 bits.
const uint64_t K4[3] = {0xA0761D6478BD642Full, 0xE7037ED1A0B428DBull, 0x8EBC6AF09C88C6E3ull};
void Mix4(u128 &v) {
  v.hi ^= Mix64(v.lo ^ K4[0]);
  v.lo ^= Mix64(v.hi ^ K4[1]);
  v.hi ^= Mix64(v.lo ^ K4[2]);
}
void Unmix4(u128 &v) {
  v.hi ^= Mix64(v.lo ^ K4[2]);
  v.lo ^= Mix64(v.hi ^ K4[1]);
  v.hi ^= Mix64(v.lo ^ K4[0]);
}

uint8_t ComputeCpuHash() {
  uint32_t h = 0x811c9dc5;
  for (wchar_t c : g_Cpu.brand) {
    h ^= (uint8_t)c;
    h *= 0x01000193;
  }
  return (uint8_t)(h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24));
}

uint8_t GetOsType() {
#ifdef PLATFORM_WINDOWS
  return 0;
#elif defined(PLATFORM_LINUX)
  return 1;
#elif defined(PLATFORM_MACOS)
  return 2;
#else
  return 3;
#endif
}

uint8_t GetArchType() {
#if defined(_M_ARM64) || defined(__aarch64__)
  return 1;
#else
  return 0;
#endif
}

uint64_t Clamp(double v, double scale, uint64_t maxValue) {
  if (!(v > 0)) return 0;
  const double scaled = v * scale + 0.5;
  return scaled >= (double)maxValue ? maxValue : (uint64_t)scaled;
}

// [Major:4][Minor:4][OS:2][Arch:1][CPU:5][R0:16][R1:16][R2:16] (SS3 data, SS4 hi)
uint64_t PackHeader(uint64_t r0, uint64_t r1, uint64_t r2) {
  uint64_t data = 0;
  data |= ((uint64_t)(APP_VERSION_MAJOR & 0xF)) << 60;
  data |= ((uint64_t)(APP_VERSION_MINOR & 0xF)) << 56;
  data |= ((uint64_t)(GetOsType() & 0x3)) << 54;
  data |= ((uint64_t)(GetArchType() & 0x1)) << 53;
  data |= ((uint64_t)(ComputeCpuHash() & 0x1F)) << 48;
  data |= std::min<uint64_t>(r0, 0xFFFF) << 32;
  data |= std::min<uint64_t>(r1, 0xFFFF) << 16;
  data |= std::min<uint64_t>(r2, 0xFFFF);
  return data;
}

void UnpackHeader(uint64_t data, HashResult &r) {
  r.versionMajor = (data >> 60) & 0xF;
  r.versionMinor = (data >> 56) & 0xF;
  r.os = (data >> 54) & 0x3;
  r.arch = (data >> 53) & 0x1;
  r.cpuHash = (data >> 48) & 0x1F;
  r.r0 = (data >> 32) & 0xFFFF;
  r.r1 = (data >> 16) & 0xFFFF;
  r.r2 = data & 0xFFFF;
}

// SS4 lo: [Score:22 (0.01 jobs/s)][Watts:13 (0.1 W, 0 = n/a)][Complete:1][Challenge:1][Check:27]
constexpr uint64_t kScoreMax = (1ull << 22) - 1, kWattsMax = (1ull << 13) - 1;
constexpr uint64_t kCheckMask = (1ull << 27) - 1;

uint64_t Check4(uint64_t hi, uint64_t loWithoutCheck) {
  Sha256 h;
  h.Update("SS4H", 4);
  h.UpdateU64(hi);
  h.UpdateU64(loWithoutCheck);
  return h.Final().Low64() & kCheckMask;
}

HashResult ValidateSS3(const std::wstring &encoded) {
  HashResult result;
  u128 payload;
  if (!DecodeBase62(encoded, payload)) return result;
  Unmix3(payload);
  // lo = (low_data << 32) | check, hi = high_data
  const uint32_t storedCheck = (uint32_t)(payload.lo & 0xFFFFFFFF);
  const uint64_t data = (payload.hi << 32) | (payload.lo >> 32);
  if ((payload.hi >> 32) != 0 || FNV1a(&data, sizeof(data)) != storedCheck) return result;
  result.valid = true;
  result.format = 3;
  UnpackHeader(data, result);
  return result;
}

HashResult ValidateSS4(const std::wstring &encoded) {
  HashResult result;
  u128 payload;
  if (!DecodeBase62(encoded, payload)) return result;
  Unmix4(payload);
  const uint64_t check = payload.lo & kCheckMask;
  if (Check4(payload.hi, payload.lo & ~kCheckMask) != check) return result;
  result.valid = true;
  result.format = 4;
  UnpackHeader(payload.hi, result);
  const uint64_t score = payload.lo >> 42;
  const uint64_t watts = (payload.lo >> 29) & kWattsMax;
  result.onlineScore = (double)score / 100.0;
  result.hasPower = watts != 0;
  result.avgWatts = (double)watts / 10.0;
  result.complete = (payload.lo >> 28) & 1;
  result.challenge = (payload.lo >> 27) & 1;
  return result;
}
} // namespace

std::wstring GetOsName(uint8_t os) {
  switch (os) {
  case 0: return L"Windows";
  case 1: return L"Linux";
  case 2: return L"macOS";
  default: return L"Unknown";
  }
}

std::wstring GetArchNameFromCode(uint8_t arch) { return (arch == 1) ? L"ARM64" : L"x64"; }

std::wstring GenerateBenchmarkHash(const BenchHashInput &in) {
  u128 payload;
  payload.hi = PackHeader(in.r0, in.r1, in.r2);
  uint64_t lo = 0;
  lo |= Clamp(in.onlineScore, 100.0, kScoreMax) << 42;
  lo |= Clamp(in.avgWatts, 10.0, kWattsMax) << 29;
  lo |= (uint64_t)(in.complete ? 1 : 0) << 28;
  lo |= (uint64_t)(in.challenge ? 1 : 0) << 27;
  payload.lo = lo | Check4(payload.hi, lo);
  Mix4(payload);
  return L"SS4-" + EncodeBase62(payload, 22);
}

HashResult ValidateBenchmarkHash(const std::wstring &hash) {
  if (hash.length() == 20 && hash.compare(0, 4, L"SS3-") == 0) return ValidateSS3(hash.substr(4));
  if (hash.length() == 26 && hash.compare(0, 4, L"SS4-") == 0) return ValidateSS4(hash.substr(4));
  return HashResult();
}
