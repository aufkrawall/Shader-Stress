// SelfTestHandoff.cpp - --self-test units for the frame load (Handoff.h): packet
// checks, worker roles and the ring of waiting members. Helper threads end on
// events only (no sleeps, no timing assumptions); no stress workers are started.
#include "engine/Handoff.h"
#include "engine/Scheduler.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <string>
#include <thread>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
void TestPackets(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  std::vector<uint64_t> data(2048);
  HandoffPacket p;
  p.data = data.data();
  p.words = data.size();
  p.base = 7ull << 32;
  p.seed = 0x1234;
  FillPattern(p.data, p.words, p.base, HandoffSeed(p.seed, 0), 0);
  Check(CheckHandoffPacket(p).badWords == 0, "handoff: intact packet accepted");
  AdvanceHandoffPacket(p, 5);
  Check(p.generation == 1 && p.writerLp == 5 && CheckHandoffPacket(p).badWords == 0,
        "handoff: the next member accepts the rewritten packet");
  data[1000] ^= 1ull << 17;
  const HandoffCheck bit = CheckHandoffPacket(p);
  Check(bit.badWords == 1 && !bit.stale && !bit.cleared && bit.first.index == p.base + 1000 &&
            (bit.first.expected ^ bit.first.actual) == 1ull << 17,
        "handoff: one flipped bit is found and located");
  // A core that still sees the previous content of one line.
  AdvanceHandoffPacket(p, 6);
  for (size_t i = 512; i < 520; ++i) data[i] = PatternWord(p.base + i, HandoffSeed(p.seed, 1));
  const HandoffCheck stale = CheckHandoffPacket(p);
  Check(stale.badWords == 8 && stale.stale, "handoff: content of the previous handoff is named as stale",
        std::to_string(stale.badWords));
}

void TestRoles(SelfCheckFn check) {
  bool ok = true;
  std::string bad;
  for (int slots : {2, 3, 4, 8, 16, 24, 600})
    for (int comps : {0, 1, 2})
      for (int place : {0, 1, 5, slots - 1}) {
        WorkAssignment a;
        a.handoff = slots - comps;
        if (a.handoff < 2) continue;
        a.comps = comps;
        a.ramPlace = place % std::min(slots, WorkAssignment::RAM_PLACES + 1);
        const WorkAssignment u = WorkAssignment::Unpack(a.Pack());
        ok &= u == a && u.handoff == a.handoff && u.comps == comps && u.decomp == 0 && u.io == 0 &&
              u.ram == 0 && u.Active() == slots && !u.paused;
        int compute = 0;
        std::vector<int> seen((size_t)a.handoff, 0);
        for (int i = 0; i < slots; ++i) {
          const WorkerRole r = RoleOf(i, u);
          const int m = HandoffMemberOf(i, u);
          compute += r == WorkerRole::Compute;
          ok &= (r == WorkerRole::Handoff) == (m >= 0) && RamTesterIndexOf(i, u) < 0;
          if (m >= 0) ++seen[(size_t)m];
        }
        for (int s : seen) ok &= s == 1;
        ok &= compute == comps && RoleOf(slots, u) == WorkerRole::Idle && HandoffMemberOf(slots, u) < 0;
        if (!ok && bad.empty())
          bad = std::to_string(slots) + " slots, " + std::to_string(comps) + " busy, place " + std::to_string(place);
      }
  // The shared count field keeps its other meanings.
  WorkAssignment storage;
  storage.io = 12;
  WorkAssignment mixed;
  mixed.comps = 3;
  mixed.decomp = 2;
  mixed.io = 1;
  mixed.ram = 2;
  for (const WorkAssignment &a : {storage, mixed}) {
    const WorkAssignment u = WorkAssignment::Unpack(a.Pack());
    ok &= u.handoff == 0 && u.io == a.io && u.decomp == a.decomp && u.ram == a.ram;
  }
  check(ok, "handoff: every slot has one role, every member number exists once, at any placement", bad);
}

void TestRing(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) { check(ok, name, detail); };
  HandoffPlan plan;
  plan.members = 4;
  plan.packets = 6;
  plan.hops = 5;
  plan.periodUs = 1;
  plan.seed = 99;
  HandoffRing ring(plan);
  std::atomic<uint32_t> generation{0};
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> hops{0}, bad{0}, sameMember{0}, pairs{0};
  std::vector<std::thread> threads;
  for (int member = 0; member < plan.members; ++member)
    threads.emplace_back([&, member] {
      while (!stop) {
        HandoffPacket *p = ring.Take(member, generation, generation.load());
        if (!p) continue; // the assignment changed: come back with the new generation
        bad += CheckHandoffPacket(*p).badWords;
        if (p->writerLp >= 0) {
          sameMember += p->writerLp == member;
          pairs |= 1ull << (p->writerLp * plan.members + member);
        }
        AdvanceHandoffPacket(*p, member);
        ++hops;
        ring.Pass(p);
      }
    });
  // Assignment changes at any moment: the member that waits for the next frame
  // leaves too, and another one has to take over (else the frames stop here).
  for (int i = 0; i < 200; ++i) {
    const uint64_t frame = ring.Frames();
    ++generation;
    ring.Wake();
    while (ring.Frames() == frame) std::this_thread::yield();
  }
  stop = true;
  ++generation;
  ring.Wake();
  for (std::thread &t : threads) t.join();
  Check(ring.Frames() >= 200 && hops >= 199ull * 6 * 5, "handoff: frames go on across assignment changes",
        std::to_string(ring.Frames()) + " frames, " + std::to_string(hops.load()) + " handoffs");
  Check(bad == 0 && sameMember == 0, "handoff: packets arrive intact, always from another member",
        std::to_string(bad.load()) + " / " + std::to_string(sameMember.load()));
  Check(std::popcount(pairs.load()) == plan.members * (plan.members - 1),
        "handoff: every member passes packets to every other one", std::to_string(std::popcount(pairs.load())));

  std::atomic<uint32_t> one{1};
  Check(ring.Take(0, one, 0) == nullptr && ring.Take(plan.members, one, 1) == nullptr,
        "handoff: a stale admission or unknown member gets no packet");
  HandoffPlan odd;
  odd.members = odd.packets = odd.hops = 0;
  Check(HandoffRing(odd).Plan().members == 2 && HandoffRing(odd).Plan().packets == 1,
        "handoff: a ring always has two members and a packet");
}

// Regression: a worker that lost its role after its last packet never came back
// to wait for the next frame, and nobody else did: no frames until the window
// ended. (Broken code hangs here in some of the rounds.)
void TestRingWithoutReturn(SelfCheckFn check) {
  uint64_t frames = 0;
  constexpr int kRounds = 100;
  for (int round = 0; round < kRounds; ++round) {
    HandoffPlan plan; // 2 members, 1 packet
    plan.hops = 1;
    plan.periodUs = 1;
    plan.seed = (uint64_t)round;
    HandoffRing ring(plan);
    std::atomic<uint32_t> generation{0};
    std::atomic<bool> left{false};
    auto member = [&](int m) {
      // Frame 1 goes to one member, which leaves for good; frame 2 to the other.
      if (HandoffPacket *p = ring.Take(m, generation, 0)) {
        left = true;
        ring.Pass(p);
      }
    };
    std::thread a(member, 0), b(member, 1);
    a.join();
    b.join();
    frames += left ? ring.Frames() : 0;
  }
  check(frames == 2 * kRounds, "handoff: frames go on when a member does not come back", std::to_string(frames));
}

// Regression: a new window's ring was visible before its assignment, so a worker
// could enter it with its old member number.
void TestRingGeneration(SelfCheckFn check) {
  const auto ring = std::make_shared<HandoffRing>(HandoffPlan{});
  SetHandoffRing(ring, 8);
  const bool bound = !HandoffRingFor(7) && HandoffRingFor(8) == ring && !HandoffRingFor(9) && CurrentHandoffRing() == ring;
  SetHandoffRing(nullptr, 9);
  check(bound && !HandoffRingFor(8) && !HandoffRingFor(9), "handoff: packets only for workers of the same assignment", "");
}
} // namespace

void RunHandoffSelfTests(void (*check)(bool ok, const char *name, const std::string &detail)) {
  TestPackets(check);
  TestRoles(check);
  TestRing(check);
  TestRingWithoutReturn(check);
  TestRingGeneration(check);
}
