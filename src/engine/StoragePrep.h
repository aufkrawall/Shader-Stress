// StoragePrep.h - When the run time of the storage-only test starts.
//
// Every worker writes its test file before it can check a single read. That
// time depends on the drive (default: 512 MiB), so it must not count as test
// time: a slow or busy drive would end a short run before anything was read.
// Other modes write their file next to other work and do not need this.
#pragma once
#include "core/Common.h"

enum class StorageStart {
  Waiting, // files are being written: the run time stands at zero
  Starts,  // reported once: all files are ready, or writing got stuck
  Running
};

class StoragePrep {
public:
  // Mode start, before the workers get their role.
  void Begin(int workers) {
    std::lock_guard<std::mutex> lk(mtx_);
    workers_ = workers;
    ready_ = still_ = 0;
    steps_ = seenSteps_ = 0;
    state_ = StorageStart::Waiting;
  }
  // Worker: one part of its file is written / its file is ready (or given up).
  void Step() {
    std::lock_guard<std::mutex> lk(mtx_);
    ++steps_;
  }
  void FileReady() {
    std::lock_guard<std::mutex> lk(mtx_);
    ++ready_;
  }
  // Watchdog, once per check. After `stallChecks` checks in a row in which no
  // worker wrote anything the time starts anyway: a drive that stopped
  // answering must not keep a run with a time limit going forever. Counted in
  // checks and not in clock time, like StallDetector.
  StorageStart Check(int stallChecks) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (state_ != StorageStart::Waiting) return state_ = StorageStart::Running;
    const uint64_t progress = steps_ + (uint64_t)ready_;
    still_ = progress == seenSteps_ ? still_ + 1 : 0;
    seenSteps_ = progress;
    if (ready_ >= workers_ || still_ >= stallChecks) state_ = StorageStart::Starts;
    return state_;
  }
  bool Waiting() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return state_ == StorageStart::Waiting;
  }
  int Ready() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return ready_;
  }

private:
  mutable std::mutex mtx_;
  int workers_ = 0, ready_ = 0, still_ = 0;
  uint64_t steps_ = 0, seenSteps_ = 0;
  StorageStart state_ = StorageStart::Running;
};

inline StoragePrep &GlobalStoragePrep() {
  static StoragePrep prep;
  return prep;
}
