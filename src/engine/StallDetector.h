// StallDetector.h - Finds workers that stopped making progress.
//
// Compute and decompression jobs poll StopRequested() many times per second and
// count every poll in Worker::beats. A job whose loop bound or list link was
// corrupted by a hardware fault can run forever without another poll; nothing
// compares its result then, and nothing can stop the thread. With a corrupted
// amount of work it can also go on polling for ever: then the job counter stands
// still (Worker::jobs). Roles that may wait (RAM, I/O, and handoff members
// without a packet) are not judged.
//
// Counted in watchdog checks and not in clock time, so a suspended computer or
// a debugger break never looks like a stalled worker.
#pragma once
#include "core/Common.h"

enum class StallEvent { None, Stalled, Endless, Recovered };

class StallDetector {
public:
  // `checks`: checks without a stop check that count as a stall; `jobChecks`:
  // checks within one job that count as an endless one. The largest jobs take
  // about a second, so the second limit leaves room for a slow, busy computer.
  StallDetector(int checks, int jobChecks) : checks_(std::max(1, checks)), jobChecks_(std::max(1, jobChecks)) {}
  // One check of worker `idx`. `expected`: it holds a role that must poll and
  // is not paused; other checks neither count nor reset.
  StallEvent Observe(size_t idx, bool expected, uint64_t beats, uint64_t jobs) {
    if (idx >= state_.size()) state_.resize(idx + 1);
    State &s = state_[idx];
    const bool polled = !s.known || beats != s.beats, nextJob = !s.known || jobs != s.jobs;
    s.known = true;
    s.beats = beats;
    s.jobs = jobs;
    if (polled) s.still = 0;
    if (nextJob) s.sameJob = 0;
    if (nextJob || (polled && s.reported == StallEvent::Stalled)) {
      const bool was = s.reported != StallEvent::None;
      s.reported = StallEvent::None;
      return was ? StallEvent::Recovered : StallEvent::None;
    }
    if (!expected || s.reported != StallEvent::None) return StallEvent::None;
    ++s.sameJob;
    if (!polled && ++s.still >= checks_) s.reported = StallEvent::Stalled;
    else if (s.sameJob >= jobChecks_) s.reported = StallEvent::Endless;
    return s.reported;
  }
  void Reset() { state_.clear(); } // new run: its errors start at zero, so a hang counts again

private:
  struct State {
    bool known = false;
    StallEvent reported = StallEvent::None;
    int still = 0, sameJob = 0;
    uint64_t beats = 0, jobs = 0;
  };
  int checks_, jobChecks_;
  std::vector<State> state_;
};
