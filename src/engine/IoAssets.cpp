// IoAssets.cpp - Building, checking and unpacking the compressed blocks of the
// storage-only test (IoAssets.h). Transfers are handled in IoStress.cpp.
#include "engine/IoAssets.h"
#include <cstring>

uint64_t IoAssetBytesFor(uint64_t fileBytes) {
  // Blocks are packed while the file is created (~1 ms each): 64 MiB, about
  // 400 blocks, keep that below half a second per worker.
  const uint64_t bytes = std::min<uint64_t>(fileBytes / 4 * 3, 64ull << 20) / IO_CHUNK_SIZE * IO_CHUNK_SIZE;
  return bytes >= (1ull << 20) ? bytes : 0;
}

void IoAssets::Begin(uint64_t areaBytes, uint64_t seed) {
  area_ = areaBytes;
  seed_ = seed;
  staged_ = 0;
  full_ = false;
  blocks_.clear();
  stage_.clear();
  raw_.assign(kDecompChunkBytes, 0);
  packed_.assign(LzhCompressBound(kDecompChunkBytes) + IO_BLOCK_SIZE, 0);
  out_.assign(kDecompChunkBytes + LZH_OUT_SLACK, 0);
}

bool IoAssets::Build(uint64_t seed, IoAssetBlock &b) {
  GenerateDecompChunk(raw_.data(), seed, 0);
  table_.assign((size_t)1 << LZH_HASH_BITS, 0xFFFFFFFFu);
  const size_t n = LzhCompressChunk(raw_.data(), 0, kDecompChunkBytes, table_.data(), packed_.data(),
                                    LzhCompressBound(kDecompChunkBytes));
  if (n == 0) return false;
  b.seed = seed;
  b.packed = (uint32_t)n;
  b.bytes = (uint32_t)((n + IO_BLOCK_SIZE - 1) / IO_BLOCK_SIZE * IO_BLOCK_SIZE);
  std::memset(packed_.data() + n, (int)(seed & 0xFF), b.bytes - n);
  b.storedHash = HashBytes(packed_.data(), b.bytes);
  b.rawHash = HashBytes(raw_.data(), kDecompChunkBytes);
  return true;
}

bool IoAssets::Produce(uint8_t *dst, size_t len) {
  while (stage_.size() < len) {
    if (!full_) {
      IoAssetBlock b;
      if (!Build(Mix64(seed_ + (blocks_.size() + 1) * GOLDEN_RATIO), b)) return false;
      if (staged_ + b.bytes <= area_) {
        b.offset = staged_;
        blocks_.push_back(b);
        stage_.insert(stage_.end(), packed_.begin(), packed_.begin() + b.bytes);
        staged_ += b.bytes;
        continue;
      }
      full_ = true;
    }
    const size_t fill = len - stage_.size();
    stage_.insert(stage_.end(), fill, 0);
    staged_ += fill;
  }
  std::memcpy(dst, stage_.data(), len);
  stage_.erase(stage_.begin(), stage_.begin() + (std::ptrdiff_t)len);
  return true;
}

uint64_t IoAssets::DecodeHash(const IoAssetBlock &b, const uint8_t *data) {
  const size_t got = LzhDecompressChunk(data, b.packed, out_.data(), 0, kDecompChunkBytes, scratch_);
  if (fault_ == IoAssetFault::DecodeOnce || fault_ == IoAssetFault::DecodeTwice) {
    out_[kDecompChunkBytes / 3] ^= 0x08;
    fault_ = fault_ == IoAssetFault::DecodeTwice ? IoAssetFault::DecodeOnce : IoAssetFault::None;
  }
  return got == kDecompChunkBytes ? HashBytes(out_.data(), kDecompChunkBytes) : ~b.rawHash;
}

IoAssetResult IoAssets::Check(size_t i, uint8_t *data) {
  const IoAssetBlock &b = blocks_[i];
  lastHash_ = 0;
  if (HashBytes(data, b.bytes) != b.storedHash) [[unlikely]]
    return IoAssetResult::StoredWrong;
  if (fault_ == IoAssetFault::BufferFlip) {
    data[b.packed / 2] ^= 0x20;
    fault_ = IoAssetFault::None;
  }
  lastHash_ = DecodeHash(b, data);
  if (lastHash_ == b.rawHash) [[likely]]
    return IoAssetResult::Ok;
  // Wrong result: did the input survive, and does it unpack correctly now?
  if (HashBytes(data, b.bytes) != b.storedHash) return IoAssetResult::BufferChanged;
  return DecodeHash(b, data) == b.rawHash ? IoAssetResult::DecodeTransient : IoAssetResult::DecodePersistent;
}

size_t IoAssets::Compare(size_t i, const uint8_t *data, PatternError &first) {
  const IoAssetBlock &want = blocks_[i];
  IoAssetBlock b;
  if (!Build(want.seed, b) || b.bytes != want.bytes) return 0;
  size_t bad = 0;
  for (size_t at = 0; at < want.bytes; at += 8) {
    uint64_t exp, got;
    std::memcpy(&exp, packed_.data() + at, 8);
    std::memcpy(&got, data + at, 8);
    if (exp == got) continue;
    if (bad++ == 0) first = PatternError{want.offset + at, exp, got};
  }
  return bad;
}
