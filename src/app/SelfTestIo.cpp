// SelfTestIo.cpp - --self-test units for the storage I/O tester (pattern
// helpers, uncached streaming, generation rewrites, compressed blocks and
// mid-batch refill safety). Single-threaded, a few MiB, well under a second.
#include "core/Topology.h"
#include "engine/AuxStress.h"
#include "engine/IoAssets.h"
#include "engine/IoBackend.h"
#include "engine/Scheduler.h"
#include "engine/StoragePrep.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <algorithm>
#include <cstring>
#include <string>

#ifndef PLATFORM_WINDOWS
#include <unistd.h>
#endif

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
bool FileExists(const std::wstring &path) {
#ifdef PLATFORM_WINDOWS
  return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
#else
  return access(ToNarrow(path).c_str(), F_OK) == 0;
#endif
}

void TestIoPattern(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  constexpr size_t kWords = 2 * IO_BLOCK_SIZE / 8;
  std::vector<uint64_t> buf(kWords);
  FillIoChunk(buf.data(), 40, 2, 0xABC);
  PatternError first;
  Check(VerifyIoChunk(buf.data(), 40, 2, 0xABC, first) == 0,
        "io: clean chunk verifies");
  buf[IO_BLOCK_SIZE / 8 + 3] ^= 0x10;
  size_t bad = VerifyIoChunk(buf.data(), 40, 2, 0xABC, first);
  Check(bad == 1 && first.index == 41 * IO_BLOCK_SIZE + 3 * 8 &&
            (first.expected ^ first.actual) == 0x10,
        "io: corrupted word located by file offset");
  Check(VerifyIoChunk(buf.data(), 39, 2, 0xABC, first) > 500,
        "io: misdirected read (wrong block) detected");
  // Generation tags: a rewritten chunk differs from its previous version in
  // every word, generation 0 is the created file's pattern.
  FillIoChunk(buf.data(), 40, 2, IoGenerationSeed(0xABC, 3));
  Check(IoGenerationSeed(0xABC, 0) == 0xABC &&
            VerifyIoChunk(buf.data(), 40, 2, IoGenerationSeed(0xABC, 2), first) == kWords &&
            VerifyIoChunk(buf.data(), 40, 2, IoGenerationSeed(0xABC, 3), first) == 0,
        "io: generation tag changes every word (stale data detected)");

  // Read size mix: 4 KiB - 1 MiB, multiples of 4 KiB, 64 KiB most common.
  uint64_t counts[21] = {}, x = 5;
  bool shapes = true;
  for (int i = 0; i < 20000; ++i) {
    const uint32_t len = IoReadSizeFor(x = Mix64(x));
    shapes &= len >= 4096 && len <= IO_MAX_REQUEST && len % 4096 == 0 && (len & (len - 1)) == 0;
    int k = 0;
    while ((4096u << k) < len) ++k;
    counts[k]++;
  }
  int most = 0, kinds = 0;
  for (int k = 0; k < 21; ++k) {
    kinds += counts[k] > 0;
    if (counts[k] > counts[most]) most = k;
  }
  Check(shapes && kinds == 7 && (4096u << most) == 65536u, "io: read sizes 4 KiB-1 MiB, 64 KiB most common",
        "kinds " + std::to_string(kinds) + " most " + std::to_string(4096u << most));
}

// Real file, real uncached (overlapped on Windows) reads: 1 MiB, ~32 reads.
void TestIoStreamer(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t ioErrorsBefore = GetVerifyStats().ioErrors;
  const std::wstring path = IoTempFilePath(L"selftest");
  IoStreamer io;
  io.Configure(path, 1u << 20, 0x5E1F7E57ull, 4, 0); // read-only
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i)
    io.Service(true); // create phase: one 256 KiB chunk per call
  IoStreamStats st = io.Stats();
  Check(st.ready && !st.disabled && FileExists(path), "io stream: pattern file created");
  // block = true guarantees >= 1 verified read per call: no sleeps, no timing.
  for (int i = 0; i < 256 && !io.Stats().disabled &&
                  (io.Stats().reads < 32 || io.Stats().firstSweepVerified < (1u << 20)); ++i)
    io.Service(true);
  for (int i = 0; i < 4; ++i) io.Service(false); // non-blocking path with reads in flight
  st = io.Stats();
  Check(st.reads >= 32 && st.readFailures == 0 && GetVerifyStats().ioErrors == ioErrorsBefore,
        "io stream: queued uncached reads verified",
        "reads " + std::to_string(st.reads) + " failures " + std::to_string(st.readFailures));
  Check(st.firstSweepVerified == (1u << 20) && st.sweeps >= 1,
        "io stream: deterministic sweep checks every byte of the file");
  io.Shutdown(true); // cancels + drains in-flight reads before freeing buffers
  Check(!io.Configured() && !FileExists(path), "io stream: shutdown drains I/O and deletes file");
  io.Shutdown(true);
  Check(!io.Configured(), "io stream: shutdown idempotent");
  Check(st.writes == 0 && st.sectorSize >= 4096 && st.queueDepth >= 1,
        "io stream: read-only mode never rewrites; sector size queried",
        "writes " + std::to_string(st.writes) + " sector " + std::to_string(st.sectorSize));
}

// Regression: a mode switch in the GUI kept a streamer that had given up, but
// cleared the note about it; and with a folder chosen during the run it deleted
// the file in use as a leftover of an earlier run.
void TestIoStreamModeSwitch(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  const std::wstring path = IoTempFilePath(L"io_7");
  IoStreamer &io = GlobalIoStreamer();
  io.Configure(path + L".missing/x.tmp", 1u << 20, 1, 4, 0); // a folder that does not exist
  io.Service(true);
  const bool gaveUp = io.Stats().disabled && !CoverageGaps().empty();
  ClearCoverageGaps(); // the new run
  PrepareIoStream(MODE_STEADY);
  Check(gaveUp && !io.Configured(), "io stream: one that gave up starts again with the next mode");

  io.Configure(path, 1u << 20, 1, 4, 0);
  io.Service(true); // creates the file, not finished yet
  RemoveLeftoverIoFiles();
  const bool kept = FileExists(path);
  PrepareIoStream(MODE_STEADY); // a working one goes on
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i) io.Service(true);
  Check(kept && io.Stats().ready && CoverageGaps().empty(),
        "io stream: the file in use is no leftover, and a mode switch keeps it");
  ReleaseIoStream();
  Check(!FileExists(path), "io stream: released with its file");
}

// Rewrites with generation tags and mismatch classification on a real 1 MiB
// file: unlimited write budget, injected faults (corrupted transfer, lost
// write, wrong write). Bounded loops of blocking steps, no timing.
void TestIoStreamerWrites(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const uint64_t ioErrorsBefore = GetVerifyStats().ioErrors;
  const std::wstring path = IoTempFilePath(L"selftestw");
  IoStreamer io;
  io.Configure(path, 1u << 20, 0x5E1F7E58ull, 4, IO_WRITE_UNLIMITED);
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i) io.Service(true);
  for (int i = 0; i < 4000 && (io.Stats().writes < 16 || io.Stats().reads < 64) && !io.Stats().disabled; ++i)
    io.Service(true);
  IoStreamStats st = io.Stats();
  auto describe = [&](const IoStreamStats &v) {
    return "reads " + std::to_string(v.reads) + " writes " + std::to_string(v.writes) + " transient " +
           std::to_string(v.transientMismatches) + " stale " + std::to_string(v.staleMismatches) +
           " persistent " + std::to_string(v.persistentMismatches) + " quarantined " +
           std::to_string(v.quarantinedChunks);
  };
  Check(st.writes >= 16 && st.reads >= 64 && st.writeFailures == 0 && st.readFailures == 0 &&
            st.transientMismatches + st.staleMismatches + st.persistentMismatches == 0 &&
            GetVerifyStats().ioErrors == ioErrorsBefore,
        "io stream: generation rewrites interleaved with verified reads", describe(st));
  Check(st.writeReadbacks + 1 >= st.writes && st.writeReadbacks <= st.writes &&
            st.writeBytesIssued >= st.writeBytes,
        "io stream: each completed rewrite queues a verification read before the next write");

  io.InjectForTest(IoTestFault::CorruptNextRead);
  for (int i = 0; i < 64 && io.Stats().transientMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.transientMismatches == 1 && st.staleMismatches == 0 && st.persistentMismatches == 0 &&
            st.quarantinedChunks == 0,
        "io stream: corrupted transfer, clean re-read -> transient", describe(st));

  io.InjectForTest(IoTestFault::LoseNextWrite);
  for (int i = 0; i < 4000 && io.Stats().staleMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.staleMismatches == 1 && st.persistentMismatches == 0 && st.quarantinedChunks == 1,
        "io stream: lost write -> stale previous generation, chunk excluded", describe(st));

  io.ResumeWritesForTest();
  io.InjectForTest(IoTestFault::CorruptNextWrite);
  for (int i = 0; i < 4000 && io.Stats().persistentMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.persistentMismatches == 1 && st.staleMismatches == 1,
        "io stream: wrong data written -> persistent", describe(st));
  io.InjectForTest(IoTestFault::DifferentRetry);
  for (int i = 0; i < 64 && io.Stats().changedMismatches == 0; ++i) io.Service(true);
  st = io.Stats();
  Check(st.changedMismatches == 1 && st.persistentMismatches == 1 && st.quarantinedChunks == 3,
        "io stream: different corruption on retry is distinct from identical bad bytes", describe(st));
  Check(GetVerifyStats().ioErrors > ioErrorsBefore + 2, "io stream: classified mismatches count as I/O errors",
        std::to_string(GetVerifyStats().ioErrors - ioErrorsBefore));
  io.Shutdown(true);
  Check(!FileExists(path), "io stream (writes): shutdown deletes the file");

  // --io-path / GUI folder: the file goes to the chosen directory.
  const std::wstring before = IoDirectory();
  const std::wstring tmp = IoTempFilePath(L"probe");
  const std::wstring tmpDir = tmp.substr(0, tmp.find_last_of(L"\\/"));
  SetIoDirectory(tmpDir);
  const std::wstring inDir = IoTempFilePath(L"x");
  SetIoDirectory(before);
  Check(IsUsableIoDirectory(tmpDir) && !IsUsableIoDirectory(tmpDir + L"/no-such-dir-5e1f") &&
            inDir.rfind(tmpDir, 0) == 0,
        "io path: chosen directory used, missing directory rejected");
}

// Compressed blocks of the storage-only test: layout, checks and fault
// attribution on a 4 MiB area in memory.
void TestIoAssets(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  constexpr uint64_t kArea = 4ull << 20;
  auto build = [&](IoAssets &a, std::vector<uint8_t> &bytes) {
    a.Begin(kArea, 77);
    bytes.resize((size_t)kArea);
    bool ok = true;
    for (size_t at = 0; at < kArea; at += IO_CHUNK_SIZE) ok &= a.Produce(bytes.data() + at, IO_CHUNK_SIZE);
    return ok;
  };
  IoAssets a, twin;
  std::vector<uint8_t> area, same;
  bool layout = build(a, area) && build(twin, same) && area == same && a.Blocks().size() > 12;
  uint64_t end = 0;
  uint32_t profiles = 0;
  size_t stored = 0;
  bool clean = true;
  for (size_t i = 0; i < a.Blocks().size(); ++i) {
    const IoAssetBlock &b = a.Blocks()[i];
    layout &= b.offset == end && b.offset % IO_BLOCK_SIZE == 0 && b.bytes % IO_BLOCK_SIZE == 0 &&
              b.packed <= b.bytes && b.packed + IO_BLOCK_SIZE > b.bytes;
    end = b.offset + b.bytes;
    stored += b.bytes;
    profiles |= 1u << (int)DecompProfileFor(b.seed, 0);
    clean &= a.Check(i, area.data() + b.offset) == IoAssetResult::Ok;
  }
  Check(layout && end <= kArea && profiles == 0xF && stored < a.Blocks().size() * kDecompChunkBytes,
        "io assets: blocks are packed back to back, reproducible and hold all data profiles",
        std::to_string(a.Blocks().size()) + " blocks, profiles " + std::to_string(profiles));
  Check(clean, "io assets: every block unpacks to its original data");

  const IoAssetBlock b = a.Blocks()[3];
  uint8_t *data = area.data() + b.offset;
  const size_t word = b.packed / 16;
  data[word * 8 + 1] ^= 0x04;
  PatternError first;
  const bool wrong = a.Check(3, data) == IoAssetResult::StoredWrong;
  const size_t bad = a.Compare(3, data, first);
  data[word * 8 + 1] ^= 0x04;
  Check(wrong && bad == 1 && first.index == b.offset + word * 8 && (first.expected ^ first.actual) == 0x400 &&
            a.Compare(3, data, first) == 0,
        "io assets: a flipped stored bit is a storage error, located by regenerating the block",
        std::to_string(bad) + " bad word(s)");
  a.InjectForTest(IoAssetFault::DecodeOnce);
  const IoAssetResult once = a.Check(3, data);
  a.InjectForTest(IoAssetFault::DecodeTwice);
  const IoAssetResult twice = a.Check(3, data);
  a.InjectForTest(IoAssetFault::BufferFlip);
  const IoAssetResult flipped = a.Check(3, data);
  data[b.packed / 2] ^= 0x20;
  Check(once == IoAssetResult::DecodeTransient && twice == IoAssetResult::DecodePersistent &&
            flipped == IoAssetResult::BufferChanged && a.Check(3, data) == IoAssetResult::Ok,
        "io assets: intact data unpacked wrong is a CPU fault, changed in between a memory fault");
  Check(IoAssetBytesFor(32ull << 20) == 24ull << 20 && IoAssetBytesFor(512ull << 20) == 64ull << 20 &&
            IoAssetBytesFor(1ull << 20) == 0 && IoAssetBytesFor(IO_CHUNK_SIZE) == 0 &&
            IoAssetBytesFor((7ull << 20) + IO_CHUNK_SIZE) % IO_CHUNK_SIZE == 0,
        "io assets: share of the file (three quarters, at most 64 MiB, none in tiny files)");
}

// The same through a real 4 MiB file: 1 MiB of patterns, 3 MiB of blocks.
void TestIoAssetStreaming(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  const std::wstring path = IoTempFilePath(L"selftesta");
  const JobContext savedCtx = CurrentJob();
  CurrentJob().lp = GetTopology().cpus[0].lp; // injected CPU errors name a CPU
  IoStreamer io;
  io.Configure(path, 1u << 20, 0xA55E7ull, 2, IO_WRITE_UNLIMITED, 3u << 20);
  for (int i = 0; i < 64 && !io.Stats().ready && !io.Stats().disabled; ++i) io.Service(true);
  const VerifyStats before = GetVerifyStats();
  auto run = [&](auto done) {
    for (int i = 0; i < 4000 && !io.Stats().disabled && !done(io.Stats()); ++i) io.Service(true);
    return io.Stats();
  };
  IoStreamStats st = run([](const IoStreamStats &s) {
    return s.assetsUnpacked >= 2 * s.assetCount && s.writes >= 4 && s.firstSweepVerified == (1u << 20);
  });
  VerifyStats now = GetVerifyStats();
  Check(st.assetCount > 8 && st.assetsUnpacked >= 2 * st.assetCount && st.writes >= 4 &&
            st.firstSweepVerified == (1u << 20) && now.ioErrors == before.ioErrors &&
            now.cpuErrors == before.cpuErrors && now.decompPasses - before.decompPasses >= st.assetsUnpacked,
        "io assets: blocks are read, checked and unpacked next to sweeps and rewrites of the pattern area",
        std::to_string(st.assetsUnpacked) + " of " + std::to_string(st.assetCount) + " blocks, writes " +
            std::to_string(st.writes));

  // A damaged transfer may hit either kind of read: repeat until a block was hit.
  for (int i = 0; i < 200 && io.Stats().assetMismatches == 0; ++i) {
    const uint64_t seen = io.Stats().transientMismatches;
    io.InjectForTest(IoTestFault::CorruptNextRead);
    run([&](const IoStreamStats &s) { return s.transientMismatches > seen; });
  }
  st = io.Stats();
  Check(st.assetMismatches == 1 && st.assetUnpackErrors == 0 && st.quarantinedChunks == 0 &&
            GetVerifyStats().cpuErrors == before.cpuErrors,
        "io assets: a damaged transfer is a transient storage error, not a CPU error");
  for (int i = 0; i < 200 && io.Stats().assetMismatches == 1; ++i) {
    const uint64_t seen = io.Stats().changedMismatches;
    io.InjectForTest(IoTestFault::DifferentRetry);
    run([&](const IoStreamStats &s) { return s.changedMismatches > seen; });
  }
  Check(io.Stats().assetMismatches == 2 && io.Stats().quarantinedChunks >= 1,
        "io assets: a block that is wrong on both reads is excluded");

  now = GetVerifyStats();
  for (IoTestFault f : {IoTestFault::UnpackOnce, IoTestFault::UnpackTwice, IoTestFault::UnpackBuffer}) {
    const uint64_t seen = io.Stats().assetUnpackErrors;
    io.InjectForTest(f);
    run([&](const IoStreamStats &s) { return s.assetUnpackErrors > seen; });
  }
  st = io.Stats();
  const VerifyStats after = GetVerifyStats();
  Check(st.assetUnpackErrors == 3 && after.cpuErrors == now.cpuErrors + 2 &&
            after.ramErrors == now.ramErrors + 1 && after.ioErrors == now.ioErrors,
        "io assets: faults after an intact transfer count as CPU or RAM errors, not storage errors",
        std::to_string(st.assetUnpackErrors) + " unpack errors");
  io.Shutdown(true);
  Check(!FileExists(path), "io assets: shutdown deletes the file");
  CurrentJob() = savedCtx;
}

// Regression: ReadStep refilled each slot inside the completion loop after
// marking the whole batch idle, so an early refill could start a write to a
// chunk whose earlier read in the same batch still needed an uncached retry.
void TestIoBatchRefill(SelfCheckFn check) {
  struct MemBackend : IoBackend {
    std::vector<uint8_t> disk;
    std::vector<IoCompletion> ready;
    bool corruptSweep = true;
    bool CreatePatternFile(const std::wstring &) override { disk.clear(); return true; }
    bool AppendChunk(const void *p, size_t len) override {
      const auto *b = static_cast<const uint8_t *>(p);
      disk.insert(disk.end(), b, b + len);
      return true;
    }
    bool FinishCreate() override { return true; }
    bool OpenUncached(const std::wstring &, int, bool, std::wstring &m) override { m = L"mem"; return true; }
    bool Asynchronous() const override { return true; }
    void Submit(int slot, void *buf, uint64_t off, uint32_t len, bool write) override {
      if (write) std::memcpy(disk.data() + off, buf, len);
      else {
        std::memcpy(buf, disk.data() + off, len);
        if (corruptSweep && slot == 0 && len == disk.size()) {
          for (size_t at = 0; at < len; at += IO_GEN_CHUNK) static_cast<uint8_t *>(buf)[at] ^= 1;
          corruptSweep = false;
        }
      }
      ready.push_back(IoCompletion{slot, true, 0, len});
    }
    int Reap(IoCompletion *out, int max, bool) override {
      // Deliver slot 1 (clean read) before slot 0 (corrupted full-file sweep).
      std::sort(ready.begin(), ready.end(), [](const auto &a, const auto &b) { return a.slot > b.slot; });
      const int n = std::min<int>(max, (int)ready.size());
      for (int i = 0; i < n; ++i) out[i] = ready[(size_t)i];
      ready.erase(ready.begin(), ready.begin() + n);
      return n;
    }
    int InFlight() const override { return (int)ready.size(); }
    bool ReadSync(void *buf, uint64_t off, uint32_t len) override {
      std::memcpy(buf, disk.data() + off, len);
      return true;
    }
    void CancelAll() override { ready.clear(); }
    void Close() override { ready.clear(); }
    uint32_t SectorSize() const override { return 4096; }
    std::wstring Describe(const std::wstring &) const override { return L"mem"; }
    void Delete(const std::wstring &) override {}
  };
  IoStreamer io;
  io.ConfigureForTest(std::make_unique<MemBackend>(), L"mem", IO_CHUNK_SIZE, 0xB47C4ull, 2,
                      IO_WRITE_UNLIMITED, 0);
  io.Service(true); // create 256 KiB (4 chunks) and issue slots 0 (sweep) + 1 (read)
  io.Service(true); // reap both together: slot 1 refills before slot 0 verifies
  const IoStreamStats st = io.Stats();
  io.Shutdown(true);
  check(st.transientMismatches == 4 && st.changedMismatches == 0 && st.persistentMismatches == 0 &&
            st.quarantinedChunks == 0,
        "io: mid-batch refill never starts a write before the batch's reads are verified",
        "transient " + std::to_string(st.transientMismatches) + ", changed " +
            std::to_string(st.changedMismatches) + ", quarantined " + std::to_string(st.quarantinedChunks));
}

// Regression: writing the files counted as run time, so a short run on a slow or
// busy drive ended before it had checked anything.
void TestStorageStart(SelfCheckFn check) {
  StoragePrep p;
  check(p.Check(3) == StorageStart::Running && !p.Waiting(), "storage start: nothing to wait for outside the test", "");
  p.Begin(2);
  bool waits = p.Waiting();
  for (int i = 0; i < 50; ++i) { // slow, but it goes on
    p.Step();
    waits &= p.Check(3) == StorageStart::Waiting;
  }
  p.FileReady();
  for (int i = 0; i < 2; ++i) waits &= p.Check(3) == StorageStart::Waiting;
  check(waits, "storage start: the run time waits for every worker's file", "");
  p.FileReady();
  check(p.Check(3) == StorageStart::Starts && !p.Waiting() && p.Check(3) == StorageStart::Running,
        "storage start: it begins once all files are ready", "");
  p.Begin(2); // the next run; its drive stops answering after one part
  p.Step();
  const bool first = p.Check(3) == StorageStart::Waiting && p.Check(3) == StorageStart::Waiting &&
                     p.Check(3) == StorageStart::Waiting;
  check(first && p.Check(3) == StorageStart::Starts && p.Ready() == 0,
        "storage start: a drive that stopped answering does not hold up the end of the run", "");
}
} // namespace

void RunIoSelfTests(SelfCheckFn check) {
  TestIoPattern(check);
  TestIoStreamer(check);
  TestIoStreamModeSwitch(check);
  TestIoStreamerWrites(check);
  TestIoAssets(check);
  TestIoAssetStreaming(check);
  TestIoBatchRefill(check);
  TestStorageStart(check);
}
