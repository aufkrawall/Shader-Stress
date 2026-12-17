// Decompress.cpp - LZH block codec: LZ77 sequences with 24-bit offsets into
// earlier chunks, literals and tokens entropy-coded with 4-stream canonical
// Huffman (Huffman.cpp), decoded before the LZ stage. Wide copies of short,
// unpredictable lengths with overlapping matches (store-to-load forwarding),
// table-driven bit decoding and hashing: the integer load of game-asset
// decompression.
#include "workloads/Decompress.h"
#include <cstring>

namespace {
constexpr size_t kFail = (size_t)-1;
constexpr size_t kHeader = 16;

inline uint32_t Read32(const uint8_t *p) {
  uint32_t v;
  std::memcpy(&v, p, 4);
  return v;
}
inline uint32_t Load32(const uint8_t *p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
inline void Store32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}
inline uint32_t Hash4(uint32_t v) { return (v * 2654435761u) >> (32 - LZH_HASH_BITS); }

// Copies len bytes in 16-byte steps: at least one step, so a run of 0 to 16
// bytes (nearly all of them) has no length-dependent branch or library call to
// mispredict. Reads and writes up to LZH_OUT_SLACK bytes past the run; the next
// run overwrites them. src and dst must be at least 16 bytes apart when src is
// behind dst: each load then only sees bytes that are already final.
static_assert(LZH_OUT_SLACK >= 16);
inline void CopyWide(uint8_t *dst, const uint8_t *src, size_t len) {
  uint8_t *const end = dst + len;
  do {
    std::memcpy(dst, src, 16);
    dst += 16;
    src += 16;
  } while (dst < end);
}

void PutLength(std::vector<uint8_t> &out, size_t len) {
  while (len >= 255) {
    out.push_back(255);
    len -= 255;
  }
  out.push_back((uint8_t)len);
}

// Bounded continuation-length reader (255 255 ... x).
inline bool GetLength(const uint8_t *&p, const uint8_t *end, size_t &len) {
  unsigned b;
  do {
    if (p >= end) return false;
    b = *p++;
    len += b;
  } while (b == 255);
  return true;
}
} // namespace

size_t LzhCompressBound(size_t n) {
  return kHeader + 2 * HuffEncodeBound(n) + n / 255 * 2 + n + 64;
}

size_t LzhCompressChunk(const uint8_t *data, size_t start, size_t n, uint32_t *table,
                        uint8_t *dst, size_t cap, LzhStats *stats) {
  if (cap < LzhCompressBound(n)) return 0;
  // Sequences are collected into three streams first (thread-local scratch:
  // the compressor runs every few jobs, not per pass).
  static thread_local std::vector<uint8_t> lits, toks, extra;
  lits.clear();
  toks.clear();
  extra.clear();
  LzhStats st;
  const size_t end = start + n;
  const size_t matchLimit = n > LZH_TAIL ? end - LZH_TAIL : start;
  size_t anchor = start, ip = start;
  auto emit = [&](size_t off, size_t matchLen, bool last) {
    const size_t litLen = ip - anchor;
    const size_t ml = matchLen ? matchLen - LZH_MIN_MATCH : 0;
    toks.push_back((uint8_t)(((litLen < 15 ? litLen : 15) << 4) | (ml < 15 ? ml : 15)));
    if (litLen >= 15) PutLength(extra, litLen - 15);
    lits.insert(lits.end(), data + anchor, data + ip);
    st.literals += litLen;
    st.sequences++;
    if (!last) {
      extra.push_back((uint8_t)off);
      extra.push_back((uint8_t)(off >> 8));
      extra.push_back((uint8_t)(off >> 16));
      if (ml >= 15) PutLength(extra, ml - 15);
      st.matches++;
      st.matchBytes += matchLen;
      if (off > ip - start) st.farMatches++;
    }
  };
  while (ip + LZH_MIN_MATCH <= matchLimit) {
    const uint32_t seq = Read32(data + ip);
    const uint32_t h = Hash4(seq);
    const uint32_t cand = table[h];
    table[h] = (uint32_t)ip;
    if (cand != 0xFFFFFFFFu && cand < ip && ip - cand <= LZH_WINDOW && Read32(data + cand) == seq) {
      size_t len = LZH_MIN_MATCH;
      while (ip + len < matchLimit && data[cand + len] == data[ip + len]) ++len;
      emit(ip - cand, len, false);
      ip += len;
      anchor = ip;
      if (ip + LZH_MIN_MATCH <= matchLimit) table[Hash4(Read32(data + ip - 2))] = (uint32_t)(ip - 2);
    } else {
      ++ip;
    }
  }
  // Positions of the tail still feed the table for later chunks.
  for (size_t p = ip; p + LZH_MIN_MATCH <= end; ++p) table[Hash4(Read32(data + p))] = (uint32_t)p;
  ip = end;
  emit(0, 0, true);

  Store32(dst, (uint32_t)n);
  Store32(dst + 4, (uint32_t)toks.size());
  Store32(dst + 8, (uint32_t)lits.size());
  Store32(dst + 12, (uint32_t)extra.size());
  size_t at = kHeader;
  const size_t l = HuffEncode4(lits.data(), lits.size(), dst + at, cap - at);
  if (!l) return 0;
  at += l;
  const size_t t = HuffEncode4(toks.data(), toks.size(), dst + at, cap - at);
  if (!t) return 0;
  at += t;
  if (cap - at < extra.size()) return 0;
  if (!extra.empty()) std::memcpy(dst + at, extra.data(), extra.size());
  at += extra.size();
  if (stats) {
    stats->sequences += st.sequences;
    stats->matches += st.matches;
    stats->farMatches += st.farMatches;
    stats->literals += st.literals;
    stats->matchBytes += st.matchBytes;
  }
  return at;
}

size_t LzhDecompressChunk(const uint8_t *src, size_t srcLen, uint8_t *out, size_t start, size_t n,
                          LzhScratch &sc) {
  if (srcLen < kHeader) return kFail;
  const size_t raw = Load32(src), nseq = Load32(src + 4), nlit = Load32(src + 8),
               nextra = Load32(src + 12);
  if (raw != n || nlit > n || nseq == 0 || nseq > n + 1) return kFail;
  if (sc.literals.size() < nlit + LZH_OUT_SLACK) sc.literals.resize(nlit + LZH_OUT_SLACK);
  if (sc.tokens.size() < nseq) sc.tokens.resize(nseq);
  // Entropy stage first: literal and token bytes for the whole block.
  size_t at = kHeader;
  const size_t l = HuffDecode4(src + at, srcLen - at, sc.literals.data(), nlit, sc.dec);
  if (l == kFail) return kFail;
  at += l;
  const size_t t = HuffDecode4(src + at, srcLen - at, sc.tokens.data(), nseq, sc.dec);
  if (t == kFail) return kFail;
  at += t;
  if (nextra > srcLen - at) return kFail;
  const uint8_t *ex = src + at, *const exEnd = ex + nextra;
  const uint8_t *lit = sc.literals.data(), *const litEnd = lit + nlit;
  uint8_t *op = out + start;
  uint8_t *const oend = out + start + n;
  for (size_t s = 0; s < nseq; ++s) {
    const unsigned token = sc.tokens[s];
    size_t litLen = token >> 4;
    if (litLen == 15 && !GetLength(ex, exEnd, litLen)) return kFail;
    if (litLen > (size_t)(litEnd - lit) || litLen > (size_t)(oend - op)) return kFail;
    CopyWide(op, lit, litLen);
    op += litLen;
    lit += litLen;
    if (s + 1 == nseq) break; // last sequence: literals only
    if (exEnd - ex < 3) return kFail;
    const size_t off = (size_t)ex[0] | (size_t)ex[1] << 8 | (size_t)ex[2] << 16;
    ex += 3;
    if (off == 0 || off > (size_t)(op - out)) return kFail; // before the dataset start
    size_t ml = (token & 15u) + LZH_MIN_MATCH;
    if ((token & 15u) == 15u && !GetLength(ex, exEnd, ml)) return kFail;
    if (ml > (size_t)(oend - op)) return kFail;
    const uint8_t *match = op - off;
    if (off >= 16) {
      // Correct even when the match reads back bytes it just wrote.
      CopyWide(op, match, ml);
      op += ml;
    } else if (off >= 8) {
      // A history narrower than 16 bytes needs the 8-byte copy.
      uint8_t *const cpyEnd = op + ml;
      do {
        std::memcpy(op, match, 8);
        op += 8;
        match += 8;
      } while (op < cpyEnd);
      op = cpyEnd;
    } else if (off == 1) {
      std::memset(op, *match, ml); // every emitted byte repeats the same source
      op += ml;
    } else {
      // Overlapping short-offset match (run-length style): byte by byte.
      for (size_t i = 0; i < ml; ++i) op[i] = match[i];
      op += ml;
    }
  }
  if (op != oend || lit != litEnd || ex != exEnd) return kFail;
  return n;
}

uint64_t HashBytes(const uint8_t *p, size_t n) {
  uint64_t h0 = 0x9E3779B97F4A7C15ull, h1 = 0xC2B2AE3D27D4EB4Full;
  uint64_t h2 = 0x165667B19E3779F9ull, h3 = 0x27D4EB2F165667C5ull;
  size_t i = 0;
  for (; i + 64 <= n; i += 64) {
    uint64_t w[8];
    std::memcpy(w, p + i, 64);
    h0 = Rotl64((h0 ^ w[0]) * 0x9E3779B97F4A7C15ull, 31) + w[4];
    h1 = Rotl64((h1 ^ w[1]) * 0xBF58476D1CE4E5B9ull, 29) + w[5];
    h2 = Rotl64((h2 ^ w[2]) * 0x94D049BB133111EBull, 27) + w[6];
    h3 = Rotl64((h3 ^ w[3]) * 0xD6E8FEB86659FD93ull, 33) + w[7];
    // 64-bit divide on the integer side every 64 bytes (divider pressure).
    h3 ^= h0 / ((w[7] >> 31) | 0x100000001ull);
  }
  for (; i < n; ++i)
    h0 = Rotl64((h0 ^ p[i]) * 0x9E3779B97F4A7C15ull, 31);
  return Mix64(h0 ^ Rotl64(h1, 16) ^ Rotl64(h2, 32) ^ Rotl64(h3, 48) ^ n);
}
