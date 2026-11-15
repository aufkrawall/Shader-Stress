// Huffman.cpp - Canonical Huffman encoder / table-driven 4-stream decoder
// (see Huffman.h). Code construction uses integer weights and explicit tie
// breaks only, so every compiler produces identical streams.
#include "workloads/Huffman.h"
#include <algorithm>
#include <bit>
#include <cstring>

namespace {
static_assert(std::endian::native == std::endian::little, "BitReader loads little-endian words");
constexpr size_t kFail = (size_t)-1;

inline uint32_t Load32(const uint8_t *p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
inline void Store32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}
inline uint32_t Reverse(uint32_t code, int len) {
  uint32_t r = 0;
  for (int i = 0; i < len; ++i) r |= ((code >> i) & 1u) << (len - 1 - i);
  return r;
}

// Canonical codes (MSB-first values) from lengths: shorter codes first,
// equal lengths in symbol order.
void CanonicalCodes(const uint8_t lengths[256], uint16_t codes[256]) {
  uint32_t count[kHuffMaxBits + 1] = {}, next[kHuffMaxBits + 2] = {};
  for (int s = 0; s < 256; ++s) count[lengths[s]]++;
  count[0] = 0;
  uint32_t code = 0;
  for (int l = 1; l <= kHuffMaxBits; ++l) {
    code = (code + count[l - 1]) << 1;
    next[l] = code;
  }
  for (int s = 0; s < 256; ++s)
    if (lengths[s]) codes[s] = (uint16_t)next[lengths[s]]++;
}

// LSB-first bit writer into a bounded buffer.
struct BitWriter {
  uint8_t *p, *end;
  uint64_t acc = 0;
  int bits = 0;
  bool overflow = false;
  void Put(uint32_t v, int n) {
    acc |= (uint64_t)v << bits;
    bits += n;
    while (bits >= 8) {
      if (p == end) {
        overflow = true;
        return;
      }
      *p++ = (uint8_t)acc;
      acc >>= 8;
      bits -= 8;
    }
  }
  void Flush() {
    if (bits > 0) {
      if (p == end) overflow = true;
      else *p++ = (uint8_t)acc;
    }
    acc = 0;
    bits = 0;
  }
};

// LSB-first bit reader. Fast refill: one 8-byte little-endian load while 8
// bytes remain (bits above the valid count already hold the next stream
// bytes, so OR-ing them again is harmless); near the end byte by byte, then
// zeros that are counted, so a stream that is too short is detected after
// decoding instead of being read out of range. After Refill >= 56 bits.
struct BitReader {
  const uint8_t *p, *end;
  uint64_t buf = 0;
  int bits = 0;
  uint64_t phantom = 0; // zero bits consumed past the end
  void Refill() {
    if (end - p >= 8) {
      uint64_t v;
      std::memcpy(&v, p, 8);
      buf |= v << bits;
      p += (63 - bits) >> 3;
      bits |= 56;
      return;
    }
    while (bits <= 56) {
      if (p < end) {
        buf |= (uint64_t)*p++ << bits;
      } else {
        phantom += 8;
      }
      bits += 8;
    }
  }
  // Leftover zero bits at the end are not an error; reading beyond is.
  bool Overrun() const { return phantom > (uint64_t)bits; }
};
} // namespace

int HuffCodeLengths(const uint32_t counts[256], uint8_t lengths[256]) {
  std::memset(lengths, 0, 256);
  // Leaves sorted by (count, symbol): the two-queue Huffman construction
  // below then takes ties deterministically (leaf before internal node).
  uint16_t leaf[256];
  int n = 0;
  for (int s = 0; s < 256; ++s)
    if (counts[s]) leaf[n++] = (uint16_t)s;
  if (n == 0) return 0;
  if (n == 1) {
    lengths[leaf[0]] = 1;
    return 1;
  }
  std::sort(leaf, leaf + n, [&](uint16_t a, uint16_t b) {
    return counts[a] != counts[b] ? counts[a] < counts[b] : a < b;
  });
  // Nodes 0..n-1 are leaves (in sorted order), n.. internal; parent links.
  uint64_t weight[511];
  int parent[511];
  for (int i = 0; i < n; ++i) weight[i] = counts[leaf[i]];
  int li = 0, ii = n, next = n;
  auto take = [&]() {
    if (li < n && (ii >= next || weight[li] <= weight[ii])) return li++;
    return ii++;
  };
  while (next < 2 * n - 1) {
    const int a = take(), b = take();
    weight[next] = weight[a] + weight[b];
    parent[a] = parent[b] = next;
    ++next;
  }
  int depth[511];
  depth[2 * n - 2] = 0;
  for (int i = 2 * n - 3; i >= 0; --i) depth[i] = depth[parent[i]] + 1;
  // Length limit: clamp, then repair the Kraft sum by lengthening the
  // deepest codes still below the limit (rare symbols lose a little).
  uint32_t len[256];
  for (int i = 0; i < n; ++i) len[i] = (uint32_t)std::min(depth[i], kHuffMaxBits);
  auto kraft = [&]() {
    uint64_t k = 0;
    for (int i = 0; i < n; ++i) k += (uint64_t)1 << (kHuffMaxBits - len[i]);
    return k;
  };
  for (uint64_t k = kraft(); k > ((uint64_t)1 << kHuffMaxBits);) {
    int pick = -1; // longest code below the limit; among equals the rarest (lowest index)
    for (int i = 0; i < n; ++i)
      if (len[i] < (uint32_t)kHuffMaxBits && (pick < 0 || len[i] > len[pick])) pick = i;
    if (pick < 0) break; // cannot happen for n <= 256 < 2^11
    k -= (uint64_t)1 << (kHuffMaxBits - len[pick] - 1);
    len[pick]++;
  }
  for (int i = 0; i < n; ++i) lengths[leaf[i]] = (uint8_t)len[i];
  return n;
}

size_t HuffEncodeBound(size_t n) { return kHuffHeaderBytes + 4 * 8 + (n * kHuffMaxBits + 7) / 8; }

size_t HuffEncode4(const uint8_t *src, size_t n, uint8_t *dst, size_t cap) {
  if (cap < HuffEncodeBound(n)) return 0;
  uint32_t counts[256] = {};
  for (size_t i = 0; i < n; ++i) counts[src[i]]++;
  uint8_t lengths[256];
  HuffCodeLengths(counts, lengths);
  uint16_t codes[256] = {};
  CanonicalCodes(lengths, codes);
  uint32_t rev[256] = {};
  for (int s = 0; s < 256; ++s)
    if (lengths[s]) rev[s] = Reverse(codes[s], lengths[s]);
  for (int i = 0; i < 128; ++i) dst[i] = (uint8_t)(lengths[2 * i] | lengths[2 * i + 1] << 4);
  uint8_t *out = dst + kHuffHeaderBytes;
  const size_t q = (n + 3) / 4;
  for (int k = 0; k < 4; ++k) {
    const size_t from = std::min(n, q * (size_t)k), to = std::min(n, q * (size_t)(k + 1));
    BitWriter w{out, dst + cap};
    for (size_t i = from; i < to; ++i) w.Put(rev[src[i]], lengths[src[i]]);
    w.Flush();
    if (w.overflow) return 0;
    Store32(dst + 128 + 4 * k, (uint32_t)(w.p - out));
    out = w.p;
  }
  return (size_t)(out - dst);
}

size_t HuffDecode4(const uint8_t *src, size_t srcLen, uint8_t *dst, size_t n, HuffDecoder &dec) {
  if (srcLen < kHuffHeaderBytes) return kFail;
  uint8_t lengths[256];
  uint32_t count[kHuffMaxBits + 1] = {};
  for (int i = 0; i < 128; ++i) {
    lengths[2 * i] = src[i] & 15;
    lengths[2 * i + 1] = src[i] >> 4;
  }
  uint64_t kraft = 0;
  int used = 0;
  for (int s = 0; s < 256; ++s) {
    if (lengths[s] > kHuffMaxBits) return kFail;
    if (lengths[s]) {
      kraft += (uint64_t)1 << (kHuffMaxBits - lengths[s]);
      ++used;
    }
    count[lengths[s]]++;
  }
  if (kraft > ((uint64_t)1 << kHuffMaxBits) || (n && !used)) return kFail;
  uint16_t codes[256] = {};
  CanonicalCodes(lengths, codes);
  std::memset(dec.table, 0, sizeof(dec.table));
  for (int s = 0; s < 256; ++s) {
    const int l = lengths[s];
    if (!l) continue;
    const uint16_t entry = (uint16_t)(s | l << 8);
    for (uint32_t r = Reverse(codes[s], l); r < kHuffTableSize; r += 1u << l) dec.table[r] = entry;
  }
  size_t sizes[4];
  size_t total = kHuffHeaderBytes;
  for (int k = 0; k < 4; ++k) {
    sizes[k] = Load32(src + 128 + 4 * k);
    if (sizes[k] > srcLen - total) return kFail;
    total += sizes[k];
  }
  BitReader r[4];
  const uint8_t *at = src + kHuffHeaderBytes;
  for (int k = 0; k < 4; ++k) {
    r[k] = BitReader{at, at + sizes[k]};
    at += sizes[k];
  }
  const size_t q = (n + 3) / 4;
  size_t pos[4], end[4];
  for (int k = 0; k < 4; ++k) {
    pos[k] = std::min(n, q * (size_t)k);
    end[k] = std::min(n, q * (size_t)(k + 1));
  }
  bool bad = false;
  auto take = [&](int k) { // one symbol; the caller guarantees >= kHuffMaxBits bits
    BitReader &b = r[k];
    const uint16_t e = dec.table[b.buf & (kHuffTableSize - 1)];
    const int l = e >> 8;
    bad |= l == 0;
    const int use = l ? l : 1; // keep advancing on garbage; the result is discarded
    dst[pos[k]++] = (uint8_t)e;
    b.buf >>= use;
    b.bits -= use;
  };
  // Interleaved rounds: refill all four streams, then five symbols from each
  // (5 * 11 bits <= 56): four independent dependency chains per round.
  constexpr size_t kPerRefill = 56 / kHuffMaxBits;
  while (end[0] - pos[0] >= kPerRefill && end[1] - pos[1] >= kPerRefill &&
         end[2] - pos[2] >= kPerRefill && end[3] - pos[3] >= kPerRefill) {
    for (int k = 0; k < 4; ++k) r[k].Refill();
    for (size_t i = 0; i < kPerRefill; ++i) {
      take(0);
      take(1);
      take(2);
      take(3);
    }
  }
  for (int k = 0; k < 4; ++k)
    while (pos[k] < end[k]) {
      if (r[k].bits < kHuffMaxBits) r[k].Refill();
      take(k);
    }
  for (int k = 0; k < 4; ++k) bad |= r[k].Overrun();
  return bad ? kFail : total;
}
