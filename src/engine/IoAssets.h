// IoAssets.h - Compressed blocks in the file of the storage-only test. Each
// block is 256 KiB of generated game-style data, packed independently of the
// others. A completed read is checked as stored (hash), unpacked straight from
// the transfer buffer and compared with the hash of the original data, so one
// piece of data passes through drive, DMA, memory and CPU. The expected
// contents are not kept: a wrong block is generated again to locate the error.
// Not thread-safe: one instance per I/O streamer.
#pragma once
#include "engine/AuxStress.h"
#include "workloads/Decompress.h"

struct IoAssetBlock {
  uint64_t offset = 0; // from the start of the asset area, multiple of IO_BLOCK_SIZE
  uint32_t bytes = 0;  // stored size with padding, multiple of IO_BLOCK_SIZE
  uint32_t packed = 0; // compressed size
  uint64_t seed = 0;   // generator seed
  uint64_t storedHash = 0, rawHash = 0;
  bool excluded = false; // wrong on the device: not read again in this run
};

enum class IoAssetResult {
  Ok,
  StoredWrong,      // the transferred bytes differ from what was written
  BufferChanged,    // arrived intact, changed in memory while it was unpacked
  DecodeTransient,  // intact bytes, unpacked wrong once
  DecodePersistent, // intact bytes, unpacked wrong twice
};
// Self-test: damages the unpacked data of the next Check() (first or both
// attempts) or the buffer between transfer check and unpacking.
enum class IoAssetFault { None, DecodeOnce, DecodeTwice, BufferFlip };

class IoAssets {
public:
  // Starts an area of `areaBytes` (multiple of IO_CHUNK_SIZE).
  void Begin(uint64_t areaBytes, uint64_t seed);
  // Next `len` bytes of the area, in order. Builds blocks as needed (about
  // 1 ms each); what remains after the last block that fits is filler.
  bool Produce(uint8_t *dst, size_t len);
  const std::vector<IoAssetBlock> &Blocks() const { return blocks_; }
  void Exclude(size_t i) { blocks_[i].excluded = true; }
  // `data` holds the stored bytes of block i.
  IoAssetResult Check(size_t i, uint8_t *data);
  uint64_t LastHash() const { return lastHash_; } // of the unpacked data in Check
  // Compares `data` with the regenerated block: number of wrong 8-byte words,
  // the first one in `first` (index = byte offset within the area).
  size_t Compare(size_t i, const uint8_t *data, PatternError &first);
  void InjectForTest(IoAssetFault f) { fault_ = f; }

private:
  bool Build(uint64_t seed, IoAssetBlock &b); // into packed_
  uint64_t DecodeHash(const IoAssetBlock &b, const uint8_t *data);

  uint64_t area_ = 0, seed_ = 0, staged_ = 0; // staged_: area bytes laid out so far
  bool full_ = false;
  std::vector<IoAssetBlock> blocks_;
  std::vector<uint8_t> stage_, raw_, packed_, out_;
  std::vector<uint32_t> table_;
  LzhScratch scratch_;
  uint64_t lastHash_ = 0;
  IoAssetFault fault_ = IoAssetFault::None;
};

// Splits a storage-only worker's file: bytes of the compressed area (the rest
// keeps the raw pattern blocks with small reads and rewrites). Pure.
uint64_t IoAssetBytesFor(uint64_t fileBytes);
