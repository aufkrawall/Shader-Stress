// StallDetector.h - Finds workers that stopped making progress.
//
// Compute and decompression jobs poll StopRequested() many times per second and
// count every poll in Worker::beats. A job whose loop bound or list link was
// corrupted by a hardware fault can run forever without another poll; nothing
// compares its result then, and nothing can stop the thread. Roles that may wait
// (RAM, I/O, and handoff members without a packet) are not judged.
//
// Counted in watchdog checks and not in clock time, so a suspended computer or
// a debugger break never looks like a stalled worker.
#pragma once
#include "core/Common.h"

enum class StallEvent { None, Stalled, Recovered };

class StallDetector {
public:
  // `checks`: consecutive checks without progress that count as a stall.
  explicit StallDetector(int checks) : checks_(std::max(1, checks)) {}
  // One check of worker `idx`. `expected`: it holds a role that must poll and
  // is not paused; other checks neither count nor reset.
  StallEvent Observe(size_t idx, bool expected, uint64_t beats) {
    if (idx >= state_.size()) state_.resize(idx + 1);
    State &s = state_[idx];
    if (!s.known || beats != s.beats) {
      const bool was = s.stalled;
      s = State{true, false, 0, beats};
      return was ? StallEvent::Recovered : StallEvent::None;
    }
    if (!expected || s.stalled || ++s.still < checks_) return StallEvent::None;
    s.stalled = true;
    return StallEvent::Stalled;
  }
  void Reset() { state_.clear(); } // new run: its errors start at zero, so a hang counts again

private:
  struct State {
    bool known = false, stalled = false;
    int still = 0;
    uint64_t beats = 0;
  };
  int checks_;
  std::vector<State> state_;
};
