// IoStress.cpp - Verified storage streamer: writes a pattern file once per run
// (incrementally, one chunk per service step), then keeps uncached reads of
// mixed sizes (4 KiB - 1 MiB, 64 KiB most common) in flight, verifies every
// word of each completed read and, within a byte budget, rewrites 64 KiB
// chunks with a new generation of the pattern. It is driven by the pinned
// stream worker between its decompression passes, so the worker's logical CPU
// stays busy while the device works. The storage-only test reads compressed
// blocks as well and unpacks them (IoAssets.h). Platform I/O: IoBackend*.cpp;
// pattern contents and file location: IoFile.cpp.
#include "engine/AuxStress.h"
#include "core/Topology.h"
#include "engine/IoAssets.h"
#include "engine/IoBackend.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <cerrno>

namespace {
constexpr int kMaxReadFailures = 8; // consecutive failures before giving up
constexpr uint16_t kGenUnknown = 0xFFFF; // chunk content unknown: not verified until rewritten
constexpr size_t kBlocksPerGenChunk = IO_GEN_CHUNK / IO_BLOCK_SIZE;
constexpr uint32_t kSweepRequest = 256 * 1024;

// Read sizes and their weights (percent): 64 KiB most common, a tail of
// small and large requests as in asset streaming.
constexpr uint32_t kReadSizes[] = {4096, 16384, 65536, 131072, 262144, 524288, 1048576};
constexpr uint32_t kReadWeights[] = {8, 12, 40, 15, 13, 8, 4};
constexpr int kReadSizeCount = 7;
static_assert(kReadSizes[kReadSizeCount - 1] == IO_MAX_REQUEST, "largest read fills a slot buffer");

std::wstring FmtBudget(uint64_t perHour) {
  if (perHour == 0) return L"read-only (--io-readonly)";
  if (perHour == IO_WRITE_UNLIMITED) return L"budget unlimited (self-test)";
  return L"budget " + FmtBytes(perHour) + L"/h";
}
} // namespace

uint32_t IoReadSizeFor(uint64_t r) {
  uint32_t pick = (uint32_t)(r % 100);
  for (int i = 0; i < kReadSizeCount; ++i) {
    if (pick < kReadWeights[i]) return kReadSizes[i];
    pick -= kReadWeights[i];
  }
  return kReadSizes[2];
}

// ---------------------------------------------------------------------------
// IoStreamer
// ---------------------------------------------------------------------------
struct IoStreamer::Impl {
  enum class Phase { Idle, Create, Read, Disabled };
  struct Slot {
    ScopedMem buf{0};
    uint64_t offset = 0;
    uint32_t len = 0;
    bool busy = false, write = false, readback = false, sweep = false;
    uint64_t chunk = 0; // write: chunk index and the generation it carries
    uint16_t gen = 0;
    uint64_t seq = 0; // issue order
    int asset = -1;    // compressed block read by this slot, at buf + lead
    uint32_t lead = 0;
  };

  Phase phase = Phase::Idle;
  std::wstring path;
  uint64_t bytes = 0, seed = 0, budgetPerHour = 0;
  int depth = 1;
  std::unique_ptr<IoBackend> io;
  // Create phase
  ScopedMem createBuf{0};
  uint64_t written = 0;
  std::chrono::steady_clock::time_point createStart;
  // Read phase
  std::unique_ptr<Slot[]> slots; // fixed addresses: transfers reference them
  int slotCount = 0;
  ScopedMem rereadBuf{0}, writeBuf{0};
  std::vector<uint16_t> gens; // generation on the device per IO_GEN_CHUNK
  uint32_t sector = 4096;
  bool writable = false, writeInFlight = false;
  uint64_t writeChunk = 0, readStartTick = 0, sweepOffset = 0;
  uint64_t rng = 1;
  uint64_t issued = 0;
  int consecutiveFailures = 0;
  // Compressed blocks follow the pattern area [0, bytes) in the file.
  uint64_t assetBytes = 0;
  std::unique_ptr<IoAssets> assets;
  size_t assetNext = 0, assetStep = 1; // scattered order, every block once per round
  IoStreamStats stats;
  uint64_t sizeCount[kReadSizeCount] = {};
  uint64_t lastLogTick = 0, lastLogReads = 0, lastLogBytes = 0;
  bool fileExists = false;
  // Self-test fault injection (IoTestFault); one pending fault at a time.
  IoTestFault fault = IoTestFault::None;
  bool writesPaused = false; // after an injected write fault: let reads find it

  uint64_t Next() {
    rng = Mix64(rng + GOLDEN_RATIO);
    return rng;
  }

  void Submit(int i, void *buf, uint64_t offset, uint32_t len, bool write) {
    slots[i].seq = ++issued;
    io->Submit(i, buf, offset, len, write);
  }

  void Disable(const std::wstring &why) {
    g_App.Log(L"I/O streamer: " + why + L", I/O disabled for this run (worker keeps decompressing)");
    NoteCoverageGap(ErrorSource::Io, why);
    CloseAll();
    phase = Phase::Disabled;
    stats.disabled = true;
    stats.ready = false;
    AuxStatusSetIo(false, 0);
  }

  // Create phase: one chunk per call.
  void CreateStep() {
    if (!createBuf) {
      MarkIoFile(path, true); // first: from here on it is no leftover
      if (!io->CreatePatternFile(path)) {
#ifdef PLATFORM_WINDOWS
        const int64_t error = GetLastError();
#else
        const int64_t error = errno;
#endif
        Disable(L"could not create " + path + L" (error " + std::to_wstring(error) + L")");
        return;
      }
      fileExists = true;
#ifndef PLATFORM_WINDOWS
      SetCrashCleanupFile(path);
#endif
      createStart = std::chrono::steady_clock::now();
      written = 0;
      createBuf = ScopedMem(IO_CHUNK_SIZE);
      if (!createBuf) {
        Disable(L"write buffer allocation failed");
        return;
      }
    }
    uint64_t *p = createBuf.As<uint64_t>();
    if (written < bytes) {
      FillIoChunk(p, written / IO_BLOCK_SIZE, IO_CHUNK_SIZE / IO_BLOCK_SIZE, seed); // generation 0
    } else {
      if (!assets) {
        assets = std::make_unique<IoAssets>();
        assets->Begin(assetBytes, Mix64(seed ^ 0x4153534554ull));
      }
      if (!assets->Produce(createBuf.As<uint8_t>(), IO_CHUNK_SIZE)) {
        Disable(L"building the compressed blocks failed");
        return;
      }
    }
    if (!io->AppendChunk(p, IO_CHUNK_SIZE)) {
      Disable(L"write failed at offset " + FmtHex64(written));
      return;
    }
    written += IO_CHUNK_SIZE;
    if (written >= bytes + assetBytes) {
      const bool flushed = io->FinishCreate(); // reads must come from the device, not dirty cache
      createBuf = ScopedMem(0);
      if (!flushed) {
        Disable(L"flushing the pattern file failed");
        return;
      }
      StartReads();
    }
  }

  void StartReads() {
    std::wstring mode;
    writable = budgetPerHour > 0;
    if (!io->OpenUncached(path, depth, writable, mode)) {
      Disable(L"could not reopen " + path + L" uncached");
      return;
    }
    sector = io->SectorSize();
    slotCount = io->Asynchronous() ? depth : 1;
    slots = std::make_unique<Slot[]>((size_t)slotCount);
    for (int i = 0; i < slotCount; ++i) {
      slots[i].buf = ScopedMem(IO_MAX_REQUEST); // page / 64 KiB aligned (uncached I/O)
      if (!slots[i].buf) {
        Disable(L"read buffer allocation failed");
        return;
      }
    }
    rereadBuf = ScopedMem(IO_MAX_REQUEST);
    if (writable) writeBuf = ScopedMem(IO_GEN_CHUNK);
    if (!rereadBuf || (writable && !writeBuf)) {
      Disable(L"write or re-read buffer allocation failed");
      return;
    }
    gens.assign((size_t)(bytes / IO_GEN_CHUNK), 0);
    rng = seed | 1u;
    if (assets && assets->Blocks().empty()) assets.reset();
    if (assets) {
      stats.assetCount = assets->Blocks().size();
      assetStep = (size_t)RamCoprimeStep(stats.assetCount);
    }
    phase = Phase::Read;
    stats.ready = true;
    stats.sectorSize = sector;
    stats.queueDepth = slotCount;
    const double sec =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - createStart).count();
    g_App.Log(L"I/O streamer: " + FmtBytes(bytes) + L" pattern file written (" +
              Fmt("%.0f MiB/s", sec > 0 ? (double)(bytes + assetBytes) / 1048576.0 / sec : 0.0) +
              (assets ? L", plus " + std::to_wstring(stats.assetCount) + L" compressed blocks in " +
                            FmtBytes(assetBytes) + L") on "
                      : std::wstring(L", interleaved with decompression) on ")) + io->Describe(path) + L" [" + path + L"]");
    g_App.Log(L"I/O streamer: " + mode + L"; reads 4 KiB-1 MiB (64 KiB most common), queue depth " +
              std::to_wstring(slotCount) + L"; writes " +
              (writable ? L"64 KiB chunk rewrites with a generation tag, " : L"none, ") +
              FmtBudget(budgetPerHour));
    AuxStatusSetIo(true, 0);
    readStartTick = lastLogTick = GetTick();
    for (int i = 0; i < slotCount && phase == Phase::Read; ++i) Issue(i);
  }

  bool OverlapsPendingRead(uint64_t off, uint64_t len) const {
    for (int i = 0; i < slotCount; ++i) {
      const Slot &s = slots[i];
      if (s.busy && !s.write && s.offset < off + len && off < s.offset + s.len) return true;
    }
    return false;
  }

  bool WriteAllowed() const {
    if (!writable || writeInFlight || writesPaused) return false;
    if (budgetPerHour == IO_WRITE_UNLIMITED) return true;
    const double ms = (double)(GetTick() - readStartTick);
    return (double)(stats.writeBytesIssued + IO_GEN_CHUNK) <=
           ms * (double)budgetPerHour / 3600000.0;
  }

  bool TryIssueWrite(int i) {
    Slot &s = slots[i];
    for (int attempt = 0; attempt < 8; ++attempt) {
      const uint64_t c = Next() % gens.size();
      const uint64_t off = c * IO_GEN_CHUNK;
      if (OverlapsPendingRead(off, IO_GEN_CHUNK)) continue; // a read would see half of it
      const uint16_t old = gens[c];
      const uint16_t gen = old == kGenUnknown ? 1 : (uint16_t)((old + 1) % kGenUnknown);
      uint64_t *p = writeBuf.As<uint64_t>();
      uint16_t dataGen = gen;
      if (fault == IoTestFault::LoseNextWrite && old != kGenUnknown) {
        dataGen = old; // the device "keeps" the old data: a lost write
        fault = IoTestFault::None;
        writesPaused = true;
      }
      FillIoChunk(p, off / IO_BLOCK_SIZE, kBlocksPerGenChunk, IoGenerationSeed(seed, dataGen));
      if (fault == IoTestFault::CorruptNextWrite) {
        p[(IO_GEN_CHUNK / 8) / 3] ^= 1ull << 17;
        fault = IoTestFault::None;
        writesPaused = true;
      }
      s.busy = true;
      s.write = true;
      s.readback = s.sweep = false;
      s.offset = off;
      s.len = (uint32_t)IO_GEN_CHUNK;
      s.chunk = c;
      s.gen = gen;
      writeInFlight = true;
      writeChunk = c;
      stats.writeBytesIssued += s.len;
      Submit(i, p, off, s.len, true);
      return true;
    }
    return false;
  }

  void IssueRead(int i) {
    Slot &s = slots[i];
    uint64_t len = IoReadSizeFor(Next());
    len = std::min<uint64_t>((len + sector - 1) / sector * sector, bytes);
    const uint64_t positions = (bytes - len) / sector + 1;
    for (int attempt = 0; attempt < 4; ++attempt) {
      const uint64_t off = Next() % positions * sector;
      const uint64_t wOff = writeChunk * IO_GEN_CHUNK;
      if (writeInFlight && off < wOff + IO_GEN_CHUNK && wOff < off + len) continue;
      s.busy = true;
      s.write = false;
      s.readback = s.sweep = false;
      s.offset = off;
      s.len = (uint32_t)len;
      Submit(i, s.buf.ptr, off, s.len, false);
      return;
    }
    // Every pick hit the chunk being written: the slot stays idle until the next step.
  }

  bool IssueSweep(int i) {
    Slot &s = slots[i];
    const uint64_t len = std::min<uint64_t>(kSweepRequest, bytes - sweepOffset);
    const uint64_t wOff = writeChunk * IO_GEN_CHUNK;
    if (writeInFlight && sweepOffset < wOff + IO_GEN_CHUNK && wOff < sweepOffset + len)
      return false;
    s.busy = s.sweep = true;
    s.write = s.readback = false;
    s.offset = sweepOffset;
    s.len = (uint32_t)len;
    sweepOffset += len;
    if (sweepOffset == bytes) sweepOffset = 0;
    Submit(i, s.buf.ptr, s.offset, s.len, false);
    return true;
  }

  // Reads one compressed block (widened to whole sectors).
  bool IssueAsset(int i) {
    const std::vector<IoAssetBlock> &blocks = assets->Blocks();
    for (int attempt = 0; attempt < 8; ++attempt) {
      const size_t k = assetNext;
      assetNext = (assetNext + assetStep) % blocks.size();
      const uint64_t at = bytes + blocks[k].offset, from = at / sector * sector;
      const uint64_t len = (at + blocks[k].bytes - from + sector - 1) / sector * sector;
      if (blocks[k].excluded || len > IO_MAX_REQUEST) continue;
      Slot &s = slots[i];
      s.busy = true;
      s.write = s.readback = s.sweep = false;
      s.offset = from;
      s.len = (uint32_t)len;
      s.asset = (int)k;
      s.lead = (uint32_t)(at - from);
      Submit(i, s.buf.ptr, from, s.len, false);
      return true;
    }
    return false;
  }

  void Issue(int i, bool allowWrite = true) {
    slots[i].asset = -1;
    if (assets && Next() % 8 && IssueAsset(i)) return;
    // Keep one lane for deterministic coverage. With a single slot,
    // alternate the sweep with the normal random read / rewrite lane.
    if (i == 0 && (slotCount > 1 || !slots[i].sweep) && IssueSweep(i)) return;
    if (allowWrite && WriteAllowed() && TryIssueWrite(i)) return;
    IssueRead(i);
  }

  std::wstring TransferDetail(const Slot &s, const IoCompletion &done) {
    return L" at offset " + FmtHex64(s.offset) + L" (" + std::to_wstring(done.transferred) +
           L"/" + std::to_wstring(s.len) + L" bytes, OS error " + std::to_wstring(done.nativeError) + L")";
  }

  void FinishWrite(Slot &s, const IoCompletion &done) {
    if (!done.ok) {
      writeInFlight = false;
      ++stats.writeFailures;
      gens[s.chunk] = kGenUnknown; // partially written: not verifiable until rewritten
      ReportHardwareError(ErrorSource::Io, -1, L"write failed" + TransferDetail(s, done));
      if (++consecutiveFailures >= kMaxReadFailures)
        Disable(std::to_wstring(kMaxReadFailures) + L" consecutive I/O failures");
      return;
    }
    consecutiveFailures = 0;
    gens[s.chunk] = s.gen;
    ++stats.writes;
    stats.writeBytes += s.len;
    // Reuse the slot only after the write has completed, keeping the write
    // buffer separate from the verification read. Serialize the next write
    // until this read-back has completed.
    s.busy = s.readback = true;
    s.write = false;
    Submit(done.slot, s.buf.ptr, s.offset, s.len, false);
  }

  // Counts and describes a wrong transfer by what the uncached re-read gave.
  std::wstring CountKind(bool reread, bool cleanAgain, bool stale, bool sameBad,
                         const PatternError &retryFirst) {
    if (!reread) {
      ++stats.rereadFailures;
      return L"re-read failed";
    }
    if (cleanAgain) {
      ++stats.transientMismatches;
      return L"re-read clean: transient (transfer or buffer error)";
    }
    if (stale) {
      ++stats.staleMismatches;
      return L"stale: both reads returned the previous generation";
    }
    if (sameBad) {
      ++stats.persistentMismatches;
      return L"re-read reproduced the same bad bytes";
    }
    ++stats.changedMismatches;
    return L"re-read returned different bad bytes at offset " + FmtHex64(retryFirst.index) + L" (got " +
           FmtHex64(retryFirst.actual) + L")";
  }

  // A verified segment (one generation chunk of a read) mismatched: re-read
  // it uncached and classify (transient / stale previous generation /
  // persistent), report once, quarantine data that is wrong on the device.
  void Classify(Slot &s, uint64_t segOff, uint64_t segLen, uint64_t chunk, uint16_t gen,
                size_t bad, const PatternError &first) {
    const uint64_t firstBlock = segOff / IO_BLOCK_SIZE, blocks = segLen / IO_BLOCK_SIZE;
    const uint64_t *seg = s.buf.As<uint64_t>() + (segOff - s.offset) / 8;
    PatternError retryFirst, ignored;
    const bool reread = io->ReadSync(rereadBuf.ptr, segOff, (uint32_t)segLen);
    if (fault == IoTestFault::DifferentRetry) {
      if (reread) rereadBuf.As<uint64_t>()[0] ^= 1;
      fault = IoTestFault::None;
    }
    const bool cleanAgain = reread && VerifyIoChunk(rereadBuf.As<uint64_t>(), firstBlock, (size_t)blocks,
                                                    IoGenerationSeed(seed, gen), retryFirst) == 0;
    const bool sameBad = reread && !cleanAgain && std::memcmp(seg, rereadBuf.ptr, (size_t)segLen) == 0;
    const bool stale = sameBad && gen != 0 &&
                       VerifyIoChunk(seg, firstBlock, (size_t)blocks,
                                     IoGenerationSeed(seed, gen - 1), ignored) == 0;
    const std::wstring kind = CountKind(reread, cleanAgain, stale, sameBad, retryFirst);
    const bool quarantine = !cleanAgain;
    if (quarantine) {
      gens[chunk] = kGenUnknown;
      ++stats.quarantinedChunks;
    }
    ReportHardwareError(ErrorSource::Io, -1,
                        L"data mismatch at file offset " + FmtHex64(first.index) + L": expected " +
                            FmtHex64(first.expected) + L" got " + FmtHex64(first.actual) + L" (" +
                            std::to_wstring(bad) + L" bad words in the " + FmtBytes(segLen) +
                            L" segment of a " + FmtBytes(s.len) + L" read at " + FmtHex64(s.offset) +
                            L", generation " + std::to_wstring(gen) + L"; " + kind +
                            (quarantine ? L"; chunk excluded until rewritten)" : L")"));
    AddHardwareErrors(ErrorSource::Io, -1, bad - 1);
  }

  // The stored bytes of compressed block k arrived wrong (`data`).
  void ClassifyAsset(const Slot &s, size_t k, const uint8_t *data) {
    const IoAssetBlock &b = assets->Blocks()[k];
    PatternError first, retryFirst;
    const size_t bad = assets->Compare(k, data, first);
    if (bad == 0) { // every word is right: the first check itself went wrong
      const int lp = CurrentJob().lp;
      ReportHardwareError(ErrorSource::Cpu, lp,
                          L"checksum of intact storage data was wrong once on " + DescribeLp(lp) +
                              L" (compressed block " + std::to_wstring(k) + L")");
      return;
    }
    ++stats.assetMismatches;
    const bool reread = io->ReadSync(rereadBuf.ptr, s.offset, s.len);
    uint8_t *again = rereadBuf.As<uint8_t>() + s.lead;
    if (fault == IoTestFault::DifferentRetry) {
      if (reread) again[0] ^= 1;
      fault = IoTestFault::None;
    }
    const bool cleanAgain = reread && assets->Compare(k, again, retryFirst) == 0;
    const bool sameBad = reread && !cleanAgain && std::memcmp(data, again, b.bytes) == 0;
    retryFirst.index += bytes;
    const std::wstring kind = CountKind(reread, cleanAgain, false, sameBad, retryFirst);
    if (!cleanAgain) {
      assets->Exclude(k);
      ++stats.quarantinedChunks;
    }
    ReportHardwareError(ErrorSource::Io, -1,
                        L"data mismatch at file offset " + FmtHex64(bytes + first.index) + L": expected " +
                            FmtHex64(first.expected) + L" got " + FmtHex64(first.actual) + L" (" +
                            std::to_wstring(bad) + L" bad words in compressed block " + std::to_wstring(k) +
                            L", " + FmtBytes(b.bytes) + L" at " + FmtHex64(bytes + b.offset) + L"; " + kind +
                            (cleanAgain ? L")" : L"; block excluded)"));
    AddHardwareErrors(ErrorSource::Io, -1, bad - 1);
  }

  // Checks a compressed block as stored, then unpacks it from the transfer
  // buffer. Returns the stored bytes checked.
  uint64_t FinishAsset(Slot &s) {
    const size_t k = (size_t)s.asset;
    const IoAssetBlock &b = assets->Blocks()[k];
    uint8_t *data = s.buf.As<uint8_t>() + s.lead;
    const IoAssetResult r = assets->Check(k, data);
    if (r == IoAssetResult::StoredWrong) [[unlikely]] {
      ClassifyAsset(s, k, data);
      return b.bytes;
    }
    ++stats.assetsUnpacked;
    DecompressJobResult pass;
    pass.passes = 1;
    pass.failures = r != IoAssetResult::Ok;
    CountDecompPasses(pass);
    if (r != IoAssetResult::Ok) [[unlikely]] {
      ++stats.assetUnpackErrors;
      const int lp = CurrentJob().lp;
      const wchar_t *what = r == IoAssetResult::BufferChanged ? L"the buffer changed in memory while it was unpacked"
                            : r == IoAssetResult::DecodeTransient
                                ? L"transient CPU fault (second attempt correct)"
                                : L"persistent CPU fault (wrong twice from intact data)";
      ReportHardwareError(r == IoAssetResult::BufferChanged ? ErrorSource::Ram : ErrorSource::Cpu, lp,
                          L"storage data unpacked wrong on " + DescribeLp(lp) + L": compressed block " +
                              std::to_wstring(k) + L" (generator seed " + std::to_wstring(b.seed) +
                              L") arrived intact, hash " + FmtHex64(assets->LastHash()) + L", expected " +
                              FmtHex64(b.rawHash) + L"; " + what);
    }
    return b.bytes;
  }

  // Checks every word of a read from the pattern area; returns the bytes checked.
  uint64_t VerifyPatternRead(Slot &s) {
    uint64_t verified = 0;
    for (uint64_t at = s.offset; at < s.offset + s.len;) {
      const uint64_t chunk = at / IO_GEN_CHUNK;
      const uint64_t segEnd = std::min<uint64_t>((chunk + 1) * IO_GEN_CHUNK, s.offset + s.len);
      const uint16_t gen = gens[chunk];
      if (gen != kGenUnknown) {
        PatternError first;
        const size_t bad = VerifyIoChunk(s.buf.As<uint64_t>() + (at - s.offset) / 8, at / IO_BLOCK_SIZE,
                                         (size_t)((segEnd - at) / IO_BLOCK_SIZE),
                                         IoGenerationSeed(seed, gen), first);
        if (bad) [[unlikely]]
          Classify(s, at, segEnd - at, chunk, gen, bad, first);
        verified += segEnd - at;
      } else {
        stats.skippedBytes += segEnd - at;
      }
      at = segEnd;
    }
    return verified;
  }

  void FinishRead(Slot &s, const IoCompletion &done) {
    if (s.readback) writeInFlight = false;
    const bool firstSweep = s.sweep && stats.sweeps == 0;
    if (s.sweep && s.offset + s.len == bytes) ++stats.sweeps;
    if (!done.ok) {
      ++stats.readFailures;
      ReportHardwareError(ErrorSource::Io, -1,
                          std::wstring(s.readback ? L"write read-back failed" : L"read failed") +
                              TransferDetail(s, done));
      if (++consecutiveFailures >= kMaxReadFailures)
        Disable(std::to_wstring(kMaxReadFailures) + L" consecutive I/O failures");
      return;
    }
    consecutiveFailures = 0;
    if (fault == IoTestFault::CorruptNextRead || fault == IoTestFault::DifferentRetry) {
      if (s.asset >= 0) {
        const IoAssetBlock &b = assets->Blocks()[(size_t)s.asset];
        s.buf.As<uint8_t>()[s.lead + b.bytes / 2] ^= 1u << 5;
      } else {
        s.buf.As<uint64_t>()[s.len / 16] ^= 1ull << 5; // after the transfer: the device copy stays intact
      }
      if (fault == IoTestFault::CorruptNextRead) fault = IoTestFault::None;
    }
    const uint64_t verified = s.asset >= 0 ? FinishAsset(s) : VerifyPatternRead(s);
    CountIoVerified(verified);
    if (firstSweep) stats.firstSweepVerified += verified;
    if (s.readback && verified == s.len) ++stats.writeReadbacks;
    ++stats.reads;
    stats.readBytes += s.len;
    for (int k = 0; k < kReadSizeCount; ++k)
      if (s.len <= kReadSizes[k]) {
        ++sizeCount[k];
        break;
      }
    if ((stats.reads & 63) == 0) AuxStatusSetIo(true, 64);
  }

  void ReadStep(bool block) {
    ++stats.serviceCalls;
    int busy = 0;
    for (int i = 0; i < slotCount; ++i) busy += slots[i].busy;
    IoCompletion done[64];
    const int n = busy ? io->Reap(done, 64, block) : 0;
    for (int k = 0; k < n; ++k) slots[done[k].slot].busy = false;
    uint64_t oldest = ~0ull; // still in flight
    for (int i = 0; i < slotCount; ++i)
      if (slots[i].busy) oldest = std::min(oldest, slots[i].seq);
    for (int k = 0; k < n; ++k) stats.overtakes += slots[done[k].slot].seq > oldest;
    for (int k = 0; k < n && phase == Phase::Read; ++k) {
      Slot &s = slots[done[k].slot];
      if (s.write) FinishWrite(s, done[k]);
      else FinishRead(s, done[k]);
      // Refill reads at once (unpacking the next completion can take ~0.5 ms),
      // but hold writes until the last completion of the batch is verified so
      // a new write cannot race with a mismatch re-read of an earlier one.
      if (!s.busy && phase == Phase::Read) Issue(done[k].slot, k + 1 == n);
    }
    if (phase != Phase::Read) return; // disabled while processing
    if (busy && n == 0) ++stats.pendingCalls;
    if (busy && n == busy) ++stats.drainedCalls;
    for (int i = 0; i < slotCount && phase == Phase::Read; ++i)
      if (!slots[i].busy) Issue(i);
    if (phase == Phase::Read) MaybeLog();
  }

  std::wstring Counters() const {
    return std::to_wstring(stats.reads) + L" verified reads (" + FmtBytes(stats.readBytes) + L"), " +
           std::to_wstring(stats.writes) + L" rewrites (" + FmtBytes(stats.writeBytes) + L", " +
           FmtBudget(budgetPerHour) +
           Fmt("), read failures %llu, write failures %llu, mismatches transient %llu / stale %llu / "
               "persistent %llu / different on retry %llu / retry failed %llu, quarantined chunks %llu",
               (unsigned long long)stats.readFailures, (unsigned long long)stats.writeFailures,
               (unsigned long long)stats.transientMismatches, (unsigned long long)stats.staleMismatches,
               (unsigned long long)stats.persistentMismatches, (unsigned long long)stats.changedMismatches,
               (unsigned long long)stats.rereadFailures, (unsigned long long)stats.quarantinedChunks) +
           L", first sweep checked " + FmtBytes(stats.firstSweepVerified) + L" of " + FmtBytes(bytes) +
           L", rewrites checked " + std::to_wstring(stats.writeReadbacks) +
           L", write attempts " + FmtBytes(stats.writeBytesIssued) +
           (stats.assetCount
                ? L", compressed blocks unpacked " + std::to_wstring(stats.assetsUnpacked) + L" (" +
                      FmtBytes(stats.assetsUnpacked * kDecompChunkBytes) + L" of data, " +
                      std::to_wstring(stats.assetCount) + L" blocks; stored wrong " +
                      std::to_wstring(stats.assetMismatches) + L", unpacked wrong " +
                      std::to_wstring(stats.assetUnpackErrors) + L")"
                : std::wstring());
  }

  void MaybeLog() {
    const uint64_t now = GetTick();
    if (now - lastLogTick < 30000) return;
    const double sec = (double)(now - lastLogTick) / 1000.0;
    const double req = (double)(stats.reads - lastLogReads);
    const double mib = (double)(stats.readBytes - lastLogBytes) / 1048576.0;
    g_App.Log(L"I/O streamer: " + Counters() +
              Fmt("; last %.0f s: %.0f reads/s, %.0f MiB/s; service calls %llu: all pending %.0f%%, "
                  "queue drained %.0f%%",
                  sec, sec > 0 ? req / sec : 0.0, sec > 0 ? mib / sec : 0.0,
                  (unsigned long long)stats.serviceCalls,
                  stats.serviceCalls ? 100.0 * (double)stats.pendingCalls / (double)stats.serviceCalls : 0.0,
                  stats.serviceCalls ? 100.0 * (double)stats.drainedCalls / (double)stats.serviceCalls : 0.0));
    lastLogTick = now;
    lastLogReads = stats.reads;
    lastLogBytes = stats.readBytes;
  }

  std::wstring SizeMix() const {
    static const wchar_t *names[kReadSizeCount] = {L"4K", L"16K", L"64K", L"128K", L"256K", L"512K", L"1M"};
    std::wstring s;
    for (int k = 0; k < kReadSizeCount; ++k)
      s += (k ? L" " : L"") + std::wstring(names[k]) + L":" + std::to_wstring(sizeCount[k]);
    return s;
  }

  // Cancels and drains in-flight transfers before any buffer goes away.
  void CloseAll() {
    if (io) {
      io->Close();
      if (fileExists) io->Delete(path);
    }
    MarkIoFile(path, false);
    if (fileExists) {
#ifndef PLATFORM_WINDOWS
      SetCrashCleanupFile(L"");
#endif
      fileExists = false;
    }
    slots.reset();
    slotCount = 0;
    createBuf = ScopedMem(0);
    rereadBuf = ScopedMem(0);
    writeBuf = ScopedMem(0);
    writeInFlight = false;
  }
};

IoStreamer::IoStreamer() : impl_(std::make_unique<Impl>()) {}
IoStreamer::~IoStreamer() { Shutdown(true); }

void IoStreamer::Configure(const std::wstring &path, uint64_t bytes, uint64_t seed, int queueDepth,
                           uint64_t writeBytesPerHour, uint64_t assetBytes) {
  ConfigureForTest(CreateIoBackend(), path, bytes, seed, queueDepth, writeBytesPerHour, assetBytes);
}

void IoStreamer::ConfigureForTest(std::unique_ptr<IoBackend> backend, const std::wstring &path,
                                  uint64_t bytes, uint64_t seed, int queueDepth,
                                  uint64_t writeBytesPerHour, uint64_t assetBytes) {
  Shutdown(true);
  impl_ = std::make_unique<Impl>(); // fresh state (handles/buffers already released)
  Impl &m = *impl_;
  m.path = path;
  m.bytes = std::max<uint64_t>(IO_CHUNK_SIZE, bytes) & ~(uint64_t)(IO_CHUNK_SIZE - 1);
  m.seed = seed;
  m.depth = std::clamp(queueDepth, 1, 64);
  m.budgetPerHour = writeBytesPerHour;
  m.assetBytes = assetBytes / IO_CHUNK_SIZE * IO_CHUNK_SIZE;
  m.io = std::move(backend);
  m.phase = Impl::Phase::Create;
}

bool IoStreamer::Configured() const { return impl_->phase != Impl::Phase::Idle; }

void IoStreamer::Service(bool block) {
  Impl &m = *impl_;
  switch (m.phase) {
  case Impl::Phase::Create: m.CreateStep(); break;
  case Impl::Phase::Read: m.ReadStep(block); break;
  default: break;
  }
}

void IoStreamer::Shutdown(bool quiet) {
  Impl &m = *impl_;
  if (m.phase == Impl::Phase::Idle) return;
  const bool wasActive = m.phase != Impl::Phase::Disabled;
  m.CloseAll();
  if (!quiet && m.stats.reads == 0)
    g_App.Log(L"I/O coverage incomplete: no completed reads were checked.");
  if (!quiet && (wasActive || m.stats.reads != 0)) {
    const double sec = m.readStartTick ? (double)(GetTick() - m.readStartTick) / 1000.0 : 0.0;
    g_App.Log(L"I/O streamer: stopped after " + m.Counters() + L"; read sizes " + m.SizeMix() +
              Fmt("; %.0f reads/s, %.0f MiB/s over %.1f s", sec > 0 ? (double)m.stats.reads / sec : 0.0,
                  sec > 0 ? (double)m.stats.readBytes / 1048576.0 / sec : 0.0, sec) +
              Fmt("; service calls %llu (all pending %llu, drained %llu), completed ahead of an older "
                  "request %llu",
                  (unsigned long long)m.stats.serviceCalls, (unsigned long long)m.stats.pendingCalls,
                  (unsigned long long)m.stats.drainedCalls, (unsigned long long)m.stats.overtakes));
    AuxStatusSetIo(false, 0);
  }
  m.phase = Impl::Phase::Idle;
  m.stats.ready = false;
}

IoStreamStats IoStreamer::Stats() const { return impl_->stats; }

void IoStreamer::InjectForTest(IoTestFault fault) {
  const IoAssetFault unpack = fault == IoTestFault::UnpackOnce     ? IoAssetFault::DecodeOnce
                              : fault == IoTestFault::UnpackTwice  ? IoAssetFault::DecodeTwice
                              : fault == IoTestFault::UnpackBuffer ? IoAssetFault::BufferFlip
                                                                   : IoAssetFault::None;
  if (unpack == IoAssetFault::None) impl_->fault = fault;
  else if (impl_->assets) impl_->assets->InjectForTest(unpack);
}

void IoStreamer::ResumeWritesForTest() { impl_->writesPaused = false; }

std::mutex &IoStreamMutex() {
  static std::mutex m;
  return m;
}

IoStreamer &GlobalIoStreamer() {
  static IoStreamer s;
  return s;
}

bool ReleaseIoStream(bool onlyDisabled) {
  std::lock_guard<std::mutex> lk(IoStreamMutex());
  IoStreamer &s = GlobalIoStreamer();
  if (!s.Configured() || (onlyDisabled && !s.Stats().disabled)) return false;
  s.Shutdown(false);
  return true;
}
