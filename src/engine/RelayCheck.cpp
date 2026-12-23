// RelayCheck.cpp - Table and verdicts of the cross-core checks (RelayCheck.h).
// The jobs themselves run in Worker.cpp (RunRelayCheck).
#include "engine/RelayCheck.h"

void RelayTable::Reset() {
  std::lock_guard<std::mutex> lk(mtx_);
  entries_.clear();
  disputes_ = unsettled_ = 0;
  ++run_;
}

void RelayTable::Remove(std::deque<RelayEntry>::iterator it) {
  if (it->disputed) disputes_.fetch_sub(1, std::memory_order_relaxed);
  entries_.erase(it);
}

bool RelayTable::Usable(const RelayEntry &e, int core) {
  if (e.disputed && !e.confirmed && e.core == core) return true; // was its result a one-time error?
  return e.core != core && e.otherCore != core && e.skipCore != core;
}

bool RelayTable::Close(const RelayEntry &e) {
  std::lock_guard<std::mutex> lk(mtx_);
  if (e.run != run_) return false;
  --unsettled_;
  return true;
}

void RelayTable::Insert(const RelayEntry &e, bool opens) {
  std::lock_guard<std::mutex> lk(mtx_);
  if (e.run != run_) return; // repeated across a run start: its error is not in this run
  auto sameType = [&](const RelayEntry &x) { return x.type == e.type; };
  if ((size_t)std::count_if(entries_.begin(), entries_.end(), sameType) >= kCapacity) {
    // Keep unsettled disputes until a third core decides them: evict the oldest
    // non-disputed job of this type first, falling back only when all are disputed.
    auto victim = std::find_if(entries_.begin(), entries_.end(),
                               [&](const RelayEntry &x) { return x.type == e.type && !x.disputed; });
    if (victim == entries_.end()) victim = std::find_if(entries_.begin(), entries_.end(), sameType);
    if (victim->disputed) --unsettled_;
    Remove(victim);
  }
  entries_.push_back(e);
  if (e.disputed) disputes_.fetch_add(1, std::memory_order_relaxed);
  if (opens) ++unsettled_;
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
  e.run = run_;
  Insert(e, false);
}

bool RelayTable::Dispute(uint32_t type, uint64_t seed, int complexity, int coreA, int lpA, uint64_t resultA,
                         int coreB, int lpB, uint64_t resultB) {
  if (coreA < 0 || coreB < 0 || coreA == coreB) return false;
  RelayEntry e;
  e.type = type;
  e.seed = seed;
  e.complexity = complexity; // any size: one repetition settles it
  e.result = resultA;
  e.core = coreA;
  e.lp = lpA;
  e.otherCore = coreB;
  e.otherLp = lpB;
  e.otherResult = resultB;
  e.disputed = true;
  e.confirmed = false;
  e.run = run_;
  Insert(e, true);
  return true;
}

bool RelayTable::TakeDispute(int core, RelayEntry &out) {
  if (core < 0) return false;
  std::lock_guard<std::mutex> lk(mtx_);
  const auto it = std::find_if(entries_.begin(), entries_.end(),
                               [&](const RelayEntry &e) { return e.disputed && Usable(e, core); });
  if (it == entries_.end()) return false;
  out = *it;
  Remove(it);
  return true;
}

bool RelayTable::Take(uint32_t type, int core, RelayEntry &out) {
  if (core < 0) return false;
  std::lock_guard<std::mutex> lk(mtx_);
  auto usable = [&](const RelayEntry &e) { return e.type == type && Usable(e, core); };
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
  Remove(pick);
  return true;
}

size_t RelayTable::Size() {
  std::lock_guard<std::mutex> lk(mtx_);
  return entries_.size();
}

bool RelayTable::NeedsRerun(const RelayEntry &e, int core, uint64_t mine) {
  if (e.disputed && core == e.core) return false; // first core already settles on a single run
  return mine != e.result && !(e.disputed && mine == e.otherResult);
}

RelayVerdict RelayTable::Settle(const RelayEntry &e, int core, int lp, uint64_t mine, uint64_t again) {
  RelayEntry unsettled = e; // for another core, not for this one again
  if (e.disputed && core == e.core) {
    if (mine != e.result) // it cannot repeat its own result
      return Close(e) ? RelayVerdict::SuspectFirst : RelayVerdict::Agree;
    unsettled.confirmed = true;
    PutBack(unsettled);
    return RelayVerdict::Confirmed;
  }
  unsettled.skipCore = core;
  if (e.disputed) {
    if (mine == e.result || mine == e.otherResult) {
      if (!Close(e)) return RelayVerdict::Agree; // nobody to blame in this run
      return mine == e.result ? RelayVerdict::SuspectOther : RelayVerdict::SuspectFirst;
    }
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
  Insert(unsettled, true);
  return RelayVerdict::Disputed;
}

RelayTable &GlobalRelayTable() {
  static RelayTable table;
  return table;
}
