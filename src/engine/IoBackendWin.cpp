// IoBackendWin.cpp - Windows back end of the I/O streamer: unbuffered
// overlapped reads and write-through writes on per-slot events, completion
// polled with HasOverlappedIoCompleted (a memory read, no syscall).
#include "engine/IoBackend.h"

#ifdef PLATFORM_WINDOWS
namespace {
constexpr DWORD kScratchShare = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
class WinBackend final : public IoBackend {
public:
  ~WinBackend() override { Close(); }

  bool CreatePatternFile(const std::wstring &path) override {
    // Uncached, because this handle stays open for delete-on-close: a cached
    // handle keeps the file in the system cache, and Windows then runs every
    // uncached read of it one at a time, whatever the queue depth.
    create_ = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, kScratchShare, nullptr, CREATE_NEW,
                          FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_NO_BUFFERING | FILE_FLAG_DELETE_ON_CLOSE,
                          nullptr);
    return create_ != INVALID_HANDLE_VALUE;
  }
  bool AppendChunk(const void *p, size_t len) override {
    DWORD written = 0;
    return WriteFile(create_, p, (DWORD)len, &written, nullptr) && written == len;
  }
  bool FinishCreate() override {
    // Keep the delete-on-close handle open until all I/O handles are closed.
    return FlushFileBuffers(create_) != FALSE;
  }

  bool OpenUncached(const std::wstring &path, int slots, bool writable, std::wstring &mode) override {
    read_ = CreateFileW(path.c_str(), GENERIC_READ, kScratchShare, nullptr, OPEN_EXISTING,
                        FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS, nullptr);
    sync_ = CreateFileW(path.c_str(), GENERIC_READ, kScratchShare, nullptr, OPEN_EXISTING,
                        FILE_FLAG_NO_BUFFERING, nullptr);
    if (writable)
      write_ = CreateFileW(path.c_str(), GENERIC_WRITE, kScratchShare, nullptr, OPEN_EXISTING,
                           FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OVERLAPPED,
                           nullptr);
    if (read_ == INVALID_HANDLE_VALUE || sync_ == INVALID_HANDLE_VALUE ||
        (writable && write_ == INVALID_HANDLE_VALUE))
      return false;
    slots_ = std::make_unique<Slot[]>((size_t)slots);
    count_ = slots;
    for (int i = 0; i < slots; ++i) {
      slots_[i].ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
      if (!slots_[i].ov.hEvent) return false;
    }
    sector_ = QuerySector(path);
    mode = writable ? L"unbuffered overlapped reads, write-through overlapped writes"
                    : L"unbuffered overlapped reads (read-only)";
    return true;
  }

  bool Asynchronous() const override { return true; }

  void Submit(int slot, void *buf, uint64_t offset, uint32_t len, bool write) override {
    Slot &s = slots_[slot];
    HANDLE ev = s.ov.hEvent;
    s.ov = OVERLAPPED{};
    s.ov.hEvent = ev;
    s.ov.Offset = (DWORD)(offset & 0xFFFFFFFFu);
    s.ov.OffsetHigh = (DWORD)(offset >> 32);
    s.pending = true;
    s.write = write;
    s.len = len;
    s.seq = issued_++;
    const HANDLE h = write ? write_ : read_;
    const BOOL started = write ? WriteFile(h, buf, len, nullptr, &s.ov) : ReadFile(h, buf, len, nullptr, &s.ov);
    const DWORD error = started ? ERROR_SUCCESS : GetLastError();
    s.issueError = error == ERROR_IO_PENDING ? ERROR_SUCCESS : error;
    ++inFlight_;
  }

  int Reap(IoCompletion *out, int max, bool wait) override {
    int n = 0;
    for (int i = 0; i < count_ && n < max; ++i) {
      Slot &s = slots_[i];
      if (!s.pending || (!s.issueError && !HasOverlappedIoCompleted(&s.ov))) continue;
      out[n++] = Finish(i, false);
    }
    if (n == 0 && wait && inFlight_ > 0) {
      int oldest = -1;
      for (int i = 0; i < count_; ++i)
        if (slots_[i].pending && (oldest < 0 || slots_[i].seq < slots_[oldest].seq)) oldest = i;
      if (oldest >= 0) out[n++] = Finish(oldest, true);
    }
    return n;
  }
  int InFlight() const override { return inFlight_; }

  bool ReadSync(void *buf, uint64_t offset, uint32_t len) override {
    OVERLAPPED ov{}; // position only (synchronous handle)
    ov.Offset = (DWORD)(offset & 0xFFFFFFFFu);
    ov.OffsetHigh = (DWORD)(offset >> 32);
    DWORD got = 0;
    return ReadFile(sync_, buf, len, &got, &ov) && got == len;
  }

  void CancelAll() override {
    if (!slots_) return;
    if (read_ != INVALID_HANDLE_VALUE) CancelIoEx(read_, nullptr);
    if (write_ != INVALID_HANDLE_VALUE) CancelIoEx(write_, nullptr);
    for (int i = 0; i < count_; ++i)
      if (slots_[i].pending) Finish(i, true); // ERROR_OPERATION_ABORTED expected
  }

  void Close() override {
    CancelAll();
    if (slots_)
      for (int i = 0; i < count_; ++i)
        if (slots_[i].ov.hEvent) CloseHandle(slots_[i].ov.hEvent);
    slots_.reset();
    count_ = 0;
    for (HANDLE *h : {&read_, &write_, &sync_, &create_})
      if (*h != INVALID_HANDLE_VALUE) {
        CloseHandle(*h);
        *h = INVALID_HANDLE_VALUE;
      }
  }

  uint32_t SectorSize() const override { return sector_; }

  std::wstring Describe(const std::wstring &path) const override {
    wchar_t root[MAX_PATH] = {};
    if (!GetVolumePathNameW(path.c_str(), root, MAX_PATH)) return L"volume unknown";
    wchar_t fs[64] = {};
    GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fs, 64);
    ULARGE_INTEGER freeBytes{}, total{};
    GetDiskFreeSpaceExW(root, &freeBytes, &total, nullptr);
    const UINT type = GetDriveTypeW(root);
    const wchar_t *kind = type == DRIVE_FIXED ? L"fixed" : type == DRIVE_REMOVABLE ? L"removable"
                          : type == DRIVE_REMOTE ? L"network" : type == DRIVE_RAMDISK ? L"RAM disk" : L"other";
    return L"volume " + std::wstring(root) + L" (" + (fs[0] ? std::wstring(fs) : L"?") + L", " + kind +
           L", " + std::to_wstring(sector_) + L" B alignment, " + FmtBytes(freeBytes.QuadPart) +
           L" free of " + FmtBytes(total.QuadPart) + L")";
  }

  void Delete(const std::wstring &) override {} // the OS removes the file with its final handle

private:
  struct Slot {
    OVERLAPPED ov{};
    bool pending = false, write = false;
    DWORD issueError = ERROR_SUCCESS;
    uint32_t len = 0;
    uint64_t seq = 0;
  };

  IoCompletion Finish(int i, bool wait) {
    Slot &s = slots_[i];
    DWORD got = 0;
    const HANDLE h = s.write ? write_ : read_;
    DWORD error = s.issueError;
    if (!error && !GetOverlappedResult(h, &s.ov, &got, wait ? TRUE : FALSE))
      error = GetLastError();
    s.pending = false;
    --inFlight_;
    return IoCompletion{i, !error && got == s.len, (uint32_t)error, (uint32_t)got};
  }

  // Logical sector of the volume (unbuffered I/O alignment), 4 KiB to 64 KiB
  // (VirtualAlloc buffers are 64 KiB aligned).
  static uint32_t QuerySector(const std::wstring &path) {
    wchar_t root[MAX_PATH] = {};
    DWORD spc = 0, bps = 0, fc = 0, tc = 0;
    if (GetVolumePathNameW(path.c_str(), root, MAX_PATH) && GetDiskFreeSpaceW(root, &spc, &bps, &fc, &tc) &&
        bps >= 512 && bps <= 65536 && (bps & (bps - 1)) == 0)
      return std::max<uint32_t>(4096, bps);
    return 4096;
  }

  HANDLE create_ = INVALID_HANDLE_VALUE, read_ = INVALID_HANDLE_VALUE, write_ = INVALID_HANDLE_VALUE,
         sync_ = INVALID_HANDLE_VALUE;
  std::unique_ptr<Slot[]> slots_; // fixed addresses: OVERLAPPED must not move
  int count_ = 0, inFlight_ = 0;
  uint64_t issued_ = 0;
  uint32_t sector_ = 4096;
};
} // namespace

std::unique_ptr<IoBackend> CreateIoBackend() { return std::make_unique<WinBackend>(); }
#endif
