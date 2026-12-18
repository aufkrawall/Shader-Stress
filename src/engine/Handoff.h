// Handoff.h - Frame load with verified handoff between cores.
//
// A game frame is many short jobs: worker threads wake up, read what another
// core has just written, compute, write their own result and wake the next
// thread; then everybody waits for the next frame. Every other load of this
// program keeps its data on one core. Here packets travel from core to core,
// so dirty cache lines cross the L3, the ring / mesh or the links between the
// CCDs, and each member wakes from a short idle at its own time.
//
// A member checks every word of the packet it receives (wrong bits, or the
// content of an earlier handoff = stale data), repeats the small job of the
// previous member (or computes a new one), rewrites the packet and passes it on.
#pragma once
#include "core/Common.h"
#include "engine/AuxStress.h"
#include <condition_variable>

struct HandoffPlan {
  int members = 2;    // worker slots taking part
  int packets = 1;    // packets travelling at the same time (average load)
  int hops = 8;       // handoffs per packet and frame
  int periodUs = 8000; // frame time; the rest of a frame is idle
  uint64_t seed = 0;
};

struct HandoffPacket {
  uint64_t *data = nullptr;
  size_t words = 0;
  uint64_t base = 0, seed = 0; // pattern position and seed
  uint32_t generation = 0;     // content written by the last hop
  int writerLp = -1;           // logical CPU that wrote it
  int hopsLeft = 0;
  int at = -1;                 // member that holds or is about to get it
  // Job computed by the previous member, waiting for its repetition.
  bool jobPending = false;
  uint32_t jobType = 0;
  uint64_t jobSeed = 0, jobResult = 0;
  int jobComplexity = 0, jobLp = -1;
};

// Outcome of checking a received packet.
struct HandoffCheck {
  size_t badWords = 0;
  bool stale = false;  // every listed word holds the previous generation
  bool cleared = false; // the second read (from memory, x64) was right
  PatternError first;
};
// Content of generation `g` of a packet / check / rewrite to the next one.
uint64_t HandoffSeed(uint64_t packetSeed, uint32_t generation);
HandoffCheck CheckHandoffPacket(const HandoffPacket &p);
void AdvanceHandoffPacket(HandoffPacket &p, int lp);

// The packets and waiting members of one load window. Thread-safe. Members
// keep it alive (shared_ptr) while they work on a packet, so a new window never
// has to wait for the old one.
class HandoffRing {
public:
  explicit HandoffRing(const HandoffPlan &plan);
  const HandoffPlan &Plan() const { return plan_; }
  // Next packet for `member`; waits for a handoff or the next frame. nullptr
  // once `generation` differs from `seen` (the assignment changed) or on quit.
  HandoffPacket *Take(int member, const std::atomic<uint32_t> &generation, uint32_t seen);
  // Hands the packet to another member, or ends its way for this frame. The
  // frames go on even if the caller never comes back to Take.
  void Pass(HandoffPacket *p);
  void Wake(); // after an assignment change
  uint64_t Frames();
  // Smallest to largest packet; the sizes fit L1, L2 and L3.
  static constexpr size_t kPacketBytes[4] = {4096, 32768, 131072, 524288};
  static constexpr int kMaxPackets = 64;

private:
  struct Member {
    std::condition_variable cv;
    std::deque<int> inbox;
  };
  void StartFrame();      // caller holds mtx_
  void Deliver(int packet); // caller holds mtx_
  HandoffPlan plan_;
  std::unique_ptr<uint64_t[]> raw_;
  std::vector<HandoffPacket> packets_;
  std::vector<Member> members_;
  std::mutex mtx_;
  std::mt19937_64 rng_;
  std::chrono::steady_clock::time_point next_; // start of the next frame
  int live_ = 0;       // packets still travelling in this frame
  bool timer_ = false; // a member waits for the next frame on behalf of all
  uint64_t frames_ = 0;
};

// Ring of the current window (nullptr = none).
std::shared_ptr<HandoffRing> CurrentHandoffRing();
// Replaces it. A ring belongs to one assignment generation: a worker that still
// holds the previous one has another member number (or role) there.
void SetHandoffRing(std::shared_ptr<HandoffRing> ring, uint32_t generation);
std::shared_ptr<HandoffRing> HandoffRingFor(uint32_t generation); // nullptr for any other one
