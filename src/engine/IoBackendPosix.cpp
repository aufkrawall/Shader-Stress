// IoBackendPosix.cpp - Linux / macOS back ends of the I/O streamer.
//   Linux: O_DIRECT file + kernel AIO through the raw io_setup / io_submit /
//          io_getevents system calls (no libaio dependency).
//   macOS: F_NOCACHE file + POSIX AIO (aio_read / aio_write / aio_suspend).
//   Fallback (O_DIRECT rejected, e.g. tmpfs, or no AIO context): synchronous
//          pread / pwrite per request, page cache evicted after each read.
// Cross-compiled only in this project's environment: unverified at runtime.
#include "engine/IoBackend.h"

#if !defined(PLATFORM_WINDOWS)
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#if defined(PLATFORM_LINUX)
#include <linux/aio_abi.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#elif defined(PLATFORM_MACOS)
#include <aio.h>
#include <sys/mount.h>
#include <sys/param.h>
#endif

namespace {
class PosixBackend final : public IoBackend {
public:
  ~PosixBackend() override { Close(); }

  bool CreatePatternFile(const std::wstring &path) override {
    create_ = open(ToNarrow(path).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    return create_ >= 0;
  }
  bool AppendChunk(const void *p, size_t len) override {
    return write(create_, p, len) == (ssize_t)len;
  }
  bool FinishCreate() override {
    const bool ok = fsync(create_) == 0; // reads must come from the device
    close(create_);
    create_ = -1;
    return ok;
  }

  bool OpenUncached(const std::wstring &path, int slots, bool writable, std::wstring &mode) override {
    const std::string p = ToNarrow(path);
    const int flags = writable ? O_RDWR : O_RDONLY;
    slots_ = std::make_unique<Slot[]>((size_t)slots);
    count_ = slots;
#if defined(PLATFORM_LINUX)
    fd_ = open(p.c_str(), flags | O_DIRECT);
    direct_ = fd_ >= 0;
    if (!direct_) fd_ = open(p.c_str(), flags); // tmpfs and others reject O_DIRECT
    if (fd_ < 0) return false;
    if (direct_ && syscall(SYS_io_setup, slots, &ctx_) == 0) {
      async_ = true;
      mode = L"O_DIRECT, kernel AIO (io_submit)";
    } else {
      ctx_ = 0;
      mode = direct_ ? L"O_DIRECT, synchronous (io_setup failed)"
                     : L"cached + fadvise(DONTNEED), synchronous";
    }
#elif defined(PLATFORM_MACOS)
    fd_ = open(p.c_str(), flags);
    if (fd_ < 0) return false;
    fcntl(fd_, F_NOCACHE, 1);
    async_ = true;
    mode = L"F_NOCACHE, POSIX AIO";
#else
    fd_ = open(p.c_str(), flags);
    if (fd_ < 0) return false;
    mode = L"synchronous";
#endif
    // O_DIRECT needs logical-block alignment (512 or 4096 on common devices;
    // f_bsize is the file system block, often larger): 4096 covers both.
    sector_ = 4096;
    return true;
  }

  bool Asynchronous() const override { return async_; }

  void Submit(int slot, void *buf, uint64_t offset, uint32_t len, bool write) override {
    Slot &s = slots_[slot];
    s.pending = true;
    s.write = write;
    s.len = len;
    s.seq = issued_++;
    s.done = false;
    ++inFlight_;
#if defined(PLATFORM_LINUX)
    if (async_) {
      s.cb = iocb{};
      s.cb.aio_fildes = (uint32_t)fd_;
      s.cb.aio_lio_opcode = write ? IOCB_CMD_PWRITE : IOCB_CMD_PREAD;
      s.cb.aio_buf = (uint64_t)(uintptr_t)buf;
      s.cb.aio_nbytes = len;
      s.cb.aio_offset = (int64_t)offset;
      s.cb.aio_data = (uint64_t)slot;
      iocb *list[1] = {&s.cb};
      if (syscall(SYS_io_submit, ctx_, 1, list) == 1) return;
      // Queue full (EAGAIN) or not supported here: transfer synchronously.
    }
#elif defined(PLATFORM_MACOS)
    if (async_) {
      s.cb = aiocb{};
      s.cb.aio_fildes = fd_;
      s.cb.aio_buf = buf;
      s.cb.aio_nbytes = len;
      s.cb.aio_offset = (off_t)offset;
      if ((write ? aio_write(&s.cb) : aio_read(&s.cb)) == 0) return;
      // EAGAIN (kern.aioprocmax reached): transfer synchronously.
    }
#endif
    // Synchronous transfer (fallback mode or a full AIO queue); Reap reports it.
    const ssize_t got = write ? pwrite(fd_, buf, len, (off_t)offset) : pread(fd_, buf, len, (off_t)offset);
    s.SetResult(got, got < 0 ? errno : 0);
    s.done = true;
    EvictIfCached(offset, len);
  }

  int Reap(IoCompletion *out, int max, bool wait) override {
    int n = 0;
    for (int i = 0; i < count_ && n < max; ++i) // finished issues / synchronous transfers
      if (slots_[i].pending && slots_[i].done) out[n++] = Finish(i);
#if defined(PLATFORM_LINUX)
    if (async_ && n < max && inFlight_ > 0) {
      io_event ev[64];
      timespec zero{0, 0};
      const long want = std::min<long>(64, max - n);
      const long got = syscall(SYS_io_getevents, ctx_, (n == 0 && wait) ? 1 : 0, want, ev,
                               (n == 0 && wait) ? nullptr : &zero);
      for (long k = 0; k < got; ++k) {
        const int i = (int)ev[k].data;
        if (i < 0 || i >= count_ || !slots_[i].pending) continue;
        slots_[i].SetResult(ev[k].res, ev[k].res < 0 ? (int)-ev[k].res : 0);
        out[n++] = Finish(i);
      }
    }
#elif defined(PLATFORM_MACOS)
    if (async_) {
      for (int i = 0; i < count_ && n < max; ++i) {
        Slot &s = slots_[i];
        if (!s.pending || s.done) continue;
        const int error = aio_error(&s.cb);
        if (error == EINPROGRESS) continue;
        s.SetResult(aio_return(&s.cb), error);
        out[n++] = Finish(i);
      }
      if (n == 0 && wait && inFlight_ > 0) {
        int oldest = -1;
        for (int i = 0; i < count_; ++i)
          if (slots_[i].pending && !slots_[i].done && (oldest < 0 || slots_[i].seq < slots_[oldest].seq))
            oldest = i;
        if (oldest >= 0) {
          const aiocb *list[1] = {&slots_[oldest].cb};
          Slot &s = slots_[oldest];
          int error;
          while ((error = aio_error(&s.cb)) == EINPROGRESS) aio_suspend(list, 1, nullptr);
          s.SetResult(aio_return(&s.cb), error);
          out[n++] = Finish(oldest);
        }
      }
    }
#endif
    (void)wait;
    return n;
  }
  int InFlight() const override { return inFlight_; }

  bool ReadSync(void *buf, uint64_t offset, uint32_t len) override {
    const bool ok = pread(fd_, buf, len, (off_t)offset) == (ssize_t)len;
    EvictIfCached(offset, len);
    return ok;
  }

  void CancelAll() override {
    if (!slots_) return;
#if defined(PLATFORM_LINUX)
    if (async_) {
      for (int i = 0; i < count_; ++i)
        if (slots_[i].pending && !slots_[i].done) {
          io_event ev{};
          syscall(SYS_io_cancel, ctx_, &slots_[i].cb, &ev); // may fail: then drained below
        }
      while (true) { // drain: buffers must not be freed under the kernel
        int open = 0;
        for (int i = 0; i < count_; ++i) open += slots_[i].pending && !slots_[i].done;
        if (!open) break;
        io_event ev[64];
        const long got = syscall(SYS_io_getevents, ctx_, 1, 64, ev, nullptr);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        for (long k = 0; k < got; ++k) {
          const int i = (int)ev[k].data;
          if (i >= 0 && i < count_) slots_[i].done = true;
        }
      }
    }
#elif defined(PLATFORM_MACOS)
    if (async_) {
      aio_cancel(fd_, nullptr);
      for (int i = 0; i < count_; ++i)
        if (slots_[i].pending && !slots_[i].done) {
          const aiocb *list[1] = {&slots_[i].cb};
          while (aio_error(&slots_[i].cb) == EINPROGRESS) aio_suspend(list, 1, nullptr);
          aio_return(&slots_[i].cb);
        }
    }
#endif
    for (int i = 0; i < count_; ++i) slots_[i].pending = false;
    inFlight_ = 0;
  }

  void Close() override {
    CancelAll();
#if defined(PLATFORM_LINUX)
    if (ctx_) syscall(SYS_io_destroy, ctx_);
    ctx_ = 0;
#endif
    if (fd_ >= 0) close(fd_);
    if (create_ >= 0) close(create_);
    fd_ = create_ = -1;
    slots_.reset();
    count_ = 0;
  }

  uint32_t SectorSize() const override { return sector_; }

  std::wstring Describe(const std::wstring &path) const override {
    const std::string p = ToNarrow(path);
    struct statvfs vs{};
    std::wstring s = L"volume of " + path;
    (void)p;
#if defined(PLATFORM_MACOS)
    struct statfs fs{};
    if (statfs(p.c_str(), &fs) == 0)
      s = L"volume " + ToWide(fs.f_mntonname) + L" (" + ToWide(fs.f_fstypename);
    else
      s += L" (?";
#elif defined(PLATFORM_LINUX)
    struct statfs fs{};
    if (statfs(p.c_str(), &fs) == 0) {
      char t[32];
      snprintf(t, sizeof(t), "fs type 0x%lx", (unsigned long)fs.f_type);
      s += L" (" + ToWide(t);
    } else {
      s += L" (?";
    }
#else
    s += L" (?";
#endif
    if (statvfs(p.c_str(), &vs) == 0)
      s += L", " + std::to_wstring(sector_) + L" B alignment, " +
           FmtBytes((uint64_t)vs.f_bavail * vs.f_frsize) + L" free of " +
           FmtBytes((uint64_t)vs.f_blocks * vs.f_frsize);
    return s + L")";
  }

  void Delete(const std::wstring &path) override { unlink(ToNarrow(path).c_str()); }

private:
  struct Slot {
    bool pending = false, done = false, write = false;
    uint32_t len = 0;
    uint64_t seq = 0;
    uint32_t nativeError = 0, transferred = 0;
    void SetResult(int64_t result, int error) {
      nativeError = error > 0 ? (uint32_t)error : 0;
      transferred = result > 0 ? (uint32_t)result : 0;
    }
#if defined(PLATFORM_LINUX)
    iocb cb{};
#elif defined(PLATFORM_MACOS)
    aiocb cb{};
#endif
  };

  IoCompletion Finish(int i) {
    Slot &s = slots_[i];
    s.pending = false;
    --inFlight_;
    return IoCompletion{i, !s.nativeError && s.transferred == s.len, s.nativeError, s.transferred};
  }

  void EvictIfCached(uint64_t offset, uint32_t len) {
#if defined(PLATFORM_LINUX)
    if (!direct_) posix_fadvise(fd_, (off_t)offset, (off_t)len, POSIX_FADV_DONTNEED);
#else
    (void)offset;
    (void)len;
#endif
  }

  int fd_ = -1, create_ = -1;
  bool async_ = false;
  [[maybe_unused]] bool direct_ = false; // read only by the Linux eviction path
#if defined(PLATFORM_LINUX)
  aio_context_t ctx_ = 0;
#endif
  std::unique_ptr<Slot[]> slots_;
  int count_ = 0, inFlight_ = 0;
  uint64_t issued_ = 0;
  uint32_t sector_ = 4096;
};
} // namespace

std::unique_ptr<IoBackend> CreateIoBackend() { return std::make_unique<PosixBackend>(); }
#endif
