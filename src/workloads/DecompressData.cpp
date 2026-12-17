// DecompressData.cpp - Dataset generator of the decompression workload: four
// integer-only data profiles (text, binary records, float arrays, noise),
// rotated over the 16 chunks by the seed, each with far repeats that reach
// back into earlier chunks (exercising the decoder's 24-bit offsets).
#include "workloads/Decompress.h"
#include <cstring>

namespace {
struct Rng {
  uint64_t x;
  explicit Rng(uint64_t seed) : x(Mix64(seed ^ 0xA0761D6478BD642Full) | 1u) {}
  uint64_t Next() {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    return x * 0x2545F4914F6CDD1Dull;
  }
};

// Copies `len` bytes from up to LZH_WINDOW before pos (byte-wise: overlap is
// intentional). Returns the bytes written.
size_t FarRepeat(uint8_t *d, size_t pos, size_t room, Rng &r) {
  if (pos < 4096 || room < 32) return 0;
  const size_t maxOff = std::min<size_t>(pos, LZH_WINDOW);
  const size_t off = kDecompChunkBytes / 2 + (size_t)(r.Next() % (maxOff > kDecompChunkBytes / 2
                                                                     ? maxOff - kDecompChunkBytes / 2
                                                                     : maxOff));
  const size_t src = pos - std::min(off, pos);
  const size_t len = std::min<size_t>(32 + r.Next() % 480, room);
  for (size_t i = 0; i < len; ++i) d[pos + i] = d[src + i];
  return len;
}

// Words, separators, numbers, short-range repeats, runs, random bytes.
void GenText(uint8_t *d, size_t pos, size_t end, Rng &r) {
  uint8_t words[512][12];
  uint8_t wordLen[512];
  for (int w = 0; w < 512; ++w) {
    wordLen[w] = (uint8_t)(2 + r.Next() % 10);
    for (int c = 0; c < 12; ++c) words[w][c] = (uint8_t)('a' + (r.Next() % 26));
  }
  static const char seps[] = {' ', ' ', ' ', ',', '.', '\n', ';', '(', ')', '_'};
  const size_t chunkStart = pos;
  while (pos < end) {
    const uint64_t x = r.Next();
    const unsigned action = (unsigned)(x % 100);
    const size_t room = end - pos;
    if (action < 58) { // word + separator
      const int w = (int)((x >> 8) % 512);
      const size_t len = std::min<size_t>(wordLen[w], room);
      std::memcpy(d + pos, words[w], len);
      pos += len;
      if (pos < end) d[pos++] = (uint8_t)seps[(x >> 20) % sizeof(seps)];
    } else if (action < 66) { // random bytes
      const size_t len = std::min<size_t>(4 + (x >> 8) % 29, room);
      for (size_t i = 0; i < len; ++i) d[pos + i] = (uint8_t)(r.Next() >> 56);
      pos += len;
    } else if (action < 80 && pos > chunkStart + 16) { // short/medium repeat
      const size_t off = 1 + (size_t)((x >> 8) % std::min<size_t>(pos - chunkStart, 60000));
      const size_t len = std::min<size_t>(8 + (x >> 32) % 120, room);
      for (size_t i = 0; i < len; ++i) d[pos + i] = d[pos + i - off];
      pos += len;
    } else if (action < 86) { // short-period run
      const size_t period = 1 + (x >> 8) % 4, len = std::min<size_t>(8 + (x >> 16) % 200, room);
      uint8_t pat[4];
      for (uint8_t &b : pat) b = (uint8_t)(r.Next() >> 40);
      for (size_t i = 0; i < len; ++i) d[pos + i] = pat[i % period];
      pos += len;
    } else if (action < 92) { // far repeat (earlier chunks)
      const size_t len = FarRepeat(d, pos, room, r);
      pos += len ? len : 0;
      if (!len) d[pos++] = ' ';
    } else { // decimal number
      char num[24];
      const int len = snprintf(num, sizeof(num), "%llu", (unsigned long long)(r.Next() % 1000000007ull));
      const size_t l = std::min<size_t>((size_t)len, room);
      std::memcpy(d + pos, num, l);
      pos += l;
    }
  }
}

// 32-byte records: id, type, flags, position random walk, palette color,
// field checksum; occasionally a far copy of an older record run.
void GenRecords(uint8_t *d, size_t pos, size_t end, Rng &r) {
  uint32_t id = (uint32_t)r.Next(), px = 0, py = 0, pz = 0;
  uint32_t palette[16];
  for (uint32_t &c : palette) c = (uint32_t)r.Next();
  while (pos < end) {
    const uint64_t x = r.Next();
    if ((x & 63) == 0) {
      const size_t len = FarRepeat(d, pos, end - pos, r);
      if (len) {
        pos += len;
        continue;
      }
    }
    uint8_t rec[32];
    px += (uint32_t)((x >> 8) % 33) - 16;
    py += (uint32_t)((x >> 16) % 33) - 16;
    pz += (uint32_t)((x >> 24) % 9) - 4;
    const uint32_t fields[8] = {id++, (uint32_t)((x >> 32) % 6) | (uint32_t)((x >> 40) & 0x0F0F) << 16,
                                px, py, pz, palette[(x >> 48) & 15], (uint32_t)(x >> 52) & 0xFF,
                                0};
    uint32_t sum = 0;
    for (int k = 0; k < 7; ++k) sum = (sum ^ fields[k]) * 0x9E3779B1u;
    for (int k = 0; k < 8; ++k) {
      const uint32_t v = k == 7 ? sum : fields[k];
      rec[4 * k] = (uint8_t)v;
      rec[4 * k + 1] = (uint8_t)(v >> 8);
      rec[4 * k + 2] = (uint8_t)(v >> 16);
      rec[4 * k + 3] = (uint8_t)(v >> 24);
    }
    const size_t len = std::min<size_t>(32, end - pos);
    std::memcpy(d + pos, rec, len);
    pos += len;
  }
}

// float32 bit patterns of slowly varying signals (no FP arithmetic: sign,
// exponent and a mantissa random walk built from integers), 4 channels.
void GenFloats(uint8_t *d, size_t pos, size_t end, Rng &r) {
  uint32_t mant[4], expo[4];
  for (int c = 0; c < 4; ++c) {
    mant[c] = (uint32_t)r.Next() & 0x7FFFFF;
    expo[c] = 120 + (uint32_t)(r.Next() % 12);
  }
  int c = 0;
  while (pos < end) {
    const uint64_t x = r.Next();
    if ((x & 1023) == 0) {
      const size_t len = FarRepeat(d, pos, end - pos, r);
      if (len) {
        pos += len;
        continue;
      }
    }
    mant[c] = (mant[c] + (uint32_t)((x >> 8) % 4097) - 2048) & 0x7FFFFF;
    if ((x >> 30) % 512 == 0) expo[c] += ((x >> 40) & 1) ? 1 : (uint32_t)-1;
    expo[c] = std::clamp<uint32_t>(expo[c], 110, 140);
    const uint32_t bits = ((uint32_t)((x >> 50) & 1) << 31) * ((x >> 51) % 16 == 0) |
                          expo[c] << 23 | mant[c];
    const size_t len = std::min<size_t>(4, end - pos);
    for (size_t i = 0; i < len; ++i) d[pos + i] = (uint8_t)(bits >> (8 * i));
    pos += len;
    c = (c + 1) & 3;
  }
}

// Incompressible bytes whose only redundancy is far repeats.
void GenNoise(uint8_t *d, size_t pos, size_t end, Rng &r) {
  while (pos < end) {
    const uint64_t x = r.Next();
    if ((x & 7) == 0) {
      const size_t len = FarRepeat(d, pos, end - pos, r);
      if (len) {
        pos += len;
        continue;
      }
    }
    const size_t len = std::min<size_t>(8, end - pos);
    const uint64_t v = r.Next();
    for (size_t i = 0; i < len; ++i) d[pos + i] = (uint8_t)(v >> (8 * i));
    pos += len;
  }
}
} // namespace

DecompProfile DecompProfileFor(uint64_t seed, int chunk) {
  return (DecompProfile)((chunk + (int)(Mix64(seed) % 4)) % 4);
}

void GenerateDecompChunk(uint8_t *dst, uint64_t seed, int c) {
  Rng r(seed + (uint64_t)c * GOLDEN_RATIO);
  const size_t from = (size_t)c * kDecompChunkBytes, to = from + kDecompChunkBytes;
  switch (DecompProfileFor(seed, c)) {
  case DecompProfile::Text: GenText(dst, from, to, r); break;
  case DecompProfile::Records: GenRecords(dst, from, to, r); break;
  case DecompProfile::Floats: GenFloats(dst, from, to, r); break;
  case DecompProfile::Noise: GenNoise(dst, from, to, r); break;
  }
}

void GenerateDecompDataset(uint8_t *dst, uint64_t seed) {
  for (int c = 0; c < kDecompChunks; ++c) GenerateDecompChunk(dst, seed, c);
}
