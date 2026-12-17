// RelayCheck.cpp - Table and verdicts of the cross-core checks (RelayCheck.h).
// The jobs themselves run in Worker.cpp (RunRelayCheck).
#include "engine/RelayCheck.h"

void RelayTable::Reset() {
  std::lock_guard<std::mutex> lk(mtx_);
  entries_.clear();
}

void RelayTable::PutBack(const RelayEntry &e) {
  std::lock_guard<std::mutex> lk(mtx_);
  auto sameType = [&](const RelayEntry &x) { return x.type == e.type; };
  if ((size_t)std::count_if(entries_.begin(), entries_.end(), sameType) >= kCapacity) {
    // Keep unsettled disputes until a third core decides them: evict the oldest
    // non-disputed job of this type first, falling back only when all are disputed.
    auto victim = std::find_if(entries_.begin(), entries_.end(),
                               [&](const RelayEntry &x) { return x.type == e.type && !x.disputed; });
    if (victim == entries_.end()) victim = std::find_if(entries_.begin(), entries_.end(), sameType);
    entries_.erase(victim);
  }
  entries_.push_back(e);
}

void RelayTable::Store(uint32_t type, uint64_t seed, int complexity, uint64_t result, int coreA,
                       int lpA, int coreB, int lpB) {
  if (coreA < 0 || coreB < 0 || complexity > kMaxComplexity) return;
  RelayEntry e;
  e.type = type;
  e.seed = seed;
  e.complexity = complexity;
  e.result = result;
  e.core = coreA;
  e.lp = lpA;
  if (coreB != coreA) { // the pair itself already spanned two cores
    e.otherCore = coreB;
    e.otherLp = lpB;
  }
  PutBack(e);
}

bool RelayTable::Take(uint32_t type, int core, RelayEntry &out) {
  if (core < 0) return false;
  std::lock_guard<std::mutex> lk(mtx_);
  auto usable = [&](const RelayEntry &e) {
    return e.type == type && e.core != core && e.otherCore != core && e.skipCore != core;
  };
  auto pick = entries_.end();
  for (auto it = entries_.end(); it != entries_.begin();) {
    --it;
    if (!usable(*it)) continue;
    if (it->disputed) {
      pick = it;
      break;
    }
    if (pick == entries_.end()) pick = it;
  }
  if (pick == entries_.end()) return false;
  out = *pick;
  entries_.erase(pick);
  return true;
}

size_t RelayTable::Size() {
  std::lock_guard<std::mutex> lk(mtx_);
  return entries_.size();
}

bool RelayTable::NeedsRerun(const RelayEntry &e, uint64_t mine) {
  return mine != e.result && !(e.disputed && mine == e.otherResult);
}

RelayVerdict RelayTable::Settle(const RelayEntry &e, int core, int lp, uint64_t mine, uint64_t again) {
  RelayEntry unsettled = e; // for another core, not for this one again
  unsettled.skipCore = core;
  if (e.disputed) {
    if (mine == e.result) return RelayVerdict::SuspectOther;
    if (mine == e.otherResult) return RelayVerdict::SuspectFirst;
    PutBack(unsettled); // a third value decides nothing about the first two cores
    return RelayVerdict::SuspectSelf;
  }
  if (mine == e.result) {
    if (e.otherCore < 0) { // now backed by two cores: a reference for a third
      unsettled.otherCore = core;
      unsettled.otherLp = lp;
      PutBack(unsettled);
    }
    return RelayVerdict::Agree;
  }
  if (again != mine || e.otherCore >= 0) {
    PutBack(unsettled);
    return RelayVerdict::SuspectSelf;
  }
  unsettled.disputed = true;
  unsettled.otherCore = core;
  unsettled.otherLp = lp;
  unsettled.otherResult = mine;
  PutBack(unsettled);
  return RelayVerdict::Disputed;
}

RelayTable &GlobalRelayTable() {
  static RelayTable table;
  return table;
}
