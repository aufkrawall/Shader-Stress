// IoBackend.h - Platform back ends of the I/O streamer (IoStress.cpp):
// pattern file creation, uncached asynchronous reads and writes on fixed
// slots, synchronous uncached re-reads, sector size and volume description.
//   Windows: FILE_FLAG_NO_BUFFERING overlapped I/O (IoBackendWin.cpp).
//   Linux:   O_DIRECT + kernel AIO (io_submit / io_getevents) (IoBackendPosix.cpp).
//   macOS:   F_NOCACHE + POSIX AIO (aio_read / aio_write).
//   Fallback (no direct I/O or no AIO): synchronous pread/pwrite per request.
// The Linux and macOS back ends are cross-compiled only: unverified at runtime.
// Not thread-safe: the streamer serializes all calls.
#pragma once
#include "core/Common.h"
#include <memory>
#include <string>

struct IoCompletion {
  int slot = -1;
  bool ok = false; // full length transferred
  uint32_t nativeError = 0; // Win32 error or errno, 0 for a short transfer
  uint32_t transferred = 0;
};

class IoBackend {
public:
  virtual ~IoBackend() = default;
  // Create phase: buffered sequential writes, flushed to the device at the end.
  virtual bool CreatePatternFile(const std::wstring &path) = 0;
  virtual bool AppendChunk(const void *p, size_t len) = 0;
  virtual bool FinishCreate() = 0;
  // Run phase: uncached access with up to `slots` requests in flight. `mode`
  // describes what was obtained (e.g. "unbuffered overlapped").
  virtual bool OpenUncached(const std::wstring &path, int slots, bool writable,
                            std::wstring &mode) = 0;
  // False when transfers run synchronously inside Submit (the streamer then
  // keeps one request in flight, so a service step never blocks for long).
  virtual bool Asynchronous() const = 0;
  // Starts a transfer on an idle slot; buffer, offset and length must be
  // SectorSize()-aligned. A failed issue is still reaped (ok = false).
  virtual void Submit(int slot, void *buf, uint64_t offset, uint32_t len, bool write) = 0;
  // Completed transfers (at most `max`). With wait = true and nothing
  // complete, blocks until the oldest transfer in flight completes.
  virtual int Reap(IoCompletion *out, int max, bool wait) = 0;
  virtual int InFlight() const = 0;
  // Synchronous uncached read (mismatch re-reads; rare).
  virtual bool ReadSync(void *buf, uint64_t offset, uint32_t len) = 0;
  // Cancels and drains every transfer in flight (buffers may be freed after).
  virtual void CancelAll() = 0;
  virtual void Close() = 0;
  // Alignment for offsets, lengths and buffers (>= 4096, <= 64 KiB).
  virtual uint32_t SectorSize() const = 0;
  // Volume of `path`: mount point / drive, file system, sector size, space.
  virtual std::wstring Describe(const std::wstring &path) const = 0;
  virtual void Delete(const std::wstring &path) = 0;
};

std::unique_ptr<IoBackend> CreateIoBackend();
