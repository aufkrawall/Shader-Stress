// Handoff.cpp - Packets, frames and waiting of the frame load (Handoff.h). The
// hop itself (checks, jobs, reports) runs in Worker.cpp (RunHandoffJob).
#include "engine/Handoff.h"

namespace {
constexpr size_t kLineWords = 8;
std::mutex s_ringMtx;
std::shared_ptr<HandoffRing> s_ring;
uint32_t s_ringGeneration = 0; // assignment generation s_ring was published with
} // namespace

uint64_t HandoffSeed(uint64_t packetSeed, uint32_t generation) {
  return Mix64(packetSeed + (uint64_t)generation * GOLDEN_RATIO);
}

HandoffCheck CheckHandoffPacket(const HandoffPacket &p) {
  HandoffCheck c;
  PatternError records[8];
  size_t recorded = 0;
  c.badWords = VerifyPattern(p.data, p.words, p.base, HandoffSeed(p.seed, p.generation), 0, records,
                             std::size(records), &recorded);
  if (!c.badWords) return c;
  c.first = records[0];
  c.cleared = c.stale = true;
  for (size_t i = 0; i < recorded; ++i) {
    c.cleared &= records[i].transient;
    c.stale &= p.generation > 0 &&
               records[i].actual == PatternWord(records[i].index, HandoffSeed(p.seed, p.generation - 1));
  }
  return c;
}

void AdvanceHandoffPacket(HandoffPacket &p, int lp) {
  ++p.generation;
  FillPattern(p.data, p.words, p.base, HandoffSeed(p.seed, p.generation), 0);
  p.writerLp = lp;
}

HandoffRing::HandoffRing(const HandoffPlan &plan) : plan_(plan), rng_(Mix64(plan.seed ^ 0x48414E444F4646ull)) {
  plan_.members = std::max(2, plan_.members);
  plan_.packets = std::clamp(plan_.packets, 1, kMaxPackets);
  plan_.hops = std::max(1, plan_.hops);
  members_ = std::vector<Member>((size_t)plan_.members);
  size_t words = kLineWords;
  // Every size in turn, starting anywhere: few packets are not always the small ones.
  auto packetWords = [&](int i) { return kPacketBytes[(plan_.seed + (uint64_t)i) % 4] / sizeof(uint64_t); };
  for (int i = 0; i < plan_.packets; ++i) words += packetWords(i) + kLineWords;
  raw_ = std::make_unique<uint64_t[]>(words);
  // Line-aligned, with an unused line between packets: no two cores ever write
  // the same line at once.
  uint64_t *at = reinterpret_cast<uint64_t *>((reinterpret_cast<uintptr_t>(raw_.get()) + 63u) & ~uintptr_t(63u));
  packets_.resize((size_t)plan_.packets);
  for (int i = 0; i < plan_.packets; ++i) {
    HandoffPacket &p = packets_[(size_t)i];
    p.data = at;
    p.words = packetWords(i);
    p.base = (uint64_t)i << 32;
    p.seed = Mix64(plan_.seed + (uint64_t)i);
    FillPattern(p.data, p.words, p.base, HandoffSeed(p.seed, 0), 0);
    at += p.words + kLineWords;
  }
  next_ = std::chrono::steady_clock::now();
}

void HandoffRing::Deliver(int packet) {
  // Any member but the last one; over time every pair of cores is used.
  HandoffPacket &p = packets_[(size_t)packet];
  const int n = plan_.members;
  p.at = p.at < 0 ? (int)(rng_() % (uint64_t)n)
                  : (p.at + 1 + (int)(rng_() % (uint64_t)(n - 1))) % n;
  Member &m = members_[(size_t)p.at];
  m.inbox.push_back(packet);
  m.cv.notify_one();
}

void HandoffRing::StartFrame() {
  const auto now = std::chrono::steady_clock::now();
  next_ = std::max(now, next_ + std::chrono::microseconds(plan_.periodUs));
  live_ = plan_.packets;
  ++frames_;
  for (int i = 0; i < plan_.packets; ++i) {
    packets_[(size_t)i].hopsLeft = plan_.hops;
    Deliver(i);
  }
}

HandoffPacket *HandoffRing::Take(int member, const std::atomic<uint32_t> &generation, uint32_t seen) {
  std::unique_lock<std::mutex> lk(mtx_);
  auto leave = [&] {
    return generation.load(std::memory_order_acquire) != seen || g_App.quit.load(std::memory_order_relaxed);
  };
  if (member < 0 || member >= plan_.members) return nullptr;
  Member &m = members_[(size_t)member];
  while (!leave()) {
    if (!m.inbox.empty()) {
      const int i = m.inbox.front();
      m.inbox.pop_front();
      return &packets_[(size_t)i];
    }
    if (live_ == 0 && !timer_) {
      if (std::chrono::steady_clock::now() >= next_) {
        StartFrame();
        continue;
      }
      timer_ = true;
      m.cv.wait_until(lk, next_);
      timer_ = false;
    } else {
      m.cv.wait(lk);
    }
  }
  // Someone else has to wait for the next frame now.
  if (live_ == 0 && !timer_)
    for (Member &other : members_) other.cv.notify_one();
  return nullptr;
}

void HandoffRing::Pass(HandoffPacket *p) {
  std::lock_guard<std::mutex> lk(mtx_);
  if (--p->hopsLeft > 0) {
    Deliver((int)(p - packets_.data()));
  } else if (--live_ == 0) {
    // Someone has to wait for the next frame. No packet is out, so every other
    // member waits or is on its way to Take; the caller may have lost its role.
    members_[(size_t)((p->at + 1) % plan_.members)].cv.notify_one();
  }
}

void HandoffRing::Wake() {
  std::lock_guard<std::mutex> lk(mtx_); // a member between its check and its wait holds it
  for (Member &m : members_) m.cv.notify_all();
}

uint64_t HandoffRing::Frames() {
  std::lock_guard<std::mutex> lk(mtx_);
  return frames_;
}

std::shared_ptr<HandoffRing> CurrentHandoffRing() {
  std::lock_guard<std::mutex> lk(s_ringMtx);
  return s_ring;
}

void SetHandoffRing(std::shared_ptr<HandoffRing> ring, uint32_t generation) {
  std::lock_guard<std::mutex> lk(s_ringMtx);
  s_ring.swap(ring); // the old one ends with its last member
  s_ringGeneration = generation;
}

std::shared_ptr<HandoffRing> HandoffRingFor(uint32_t generation) {
  std::lock_guard<std::mutex> lk(s_ringMtx);
  return s_ringGeneration == generation ? s_ring : nullptr;
}
