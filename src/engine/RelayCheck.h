// RelayCheck.h - Cross-core checks while one compute worker runs at a time
// (core cycling, single-core phases of dynamic mode). Both halves of a job
// pair then run on the same core, so a core that is wrong in the same way
// every time agrees with itself. Finished pairs are therefore kept and
// repeated by the next core; where two cores disagree reproducibly, a third
// core decides which of them is wrong. Job pairs of the other loads that differ
// end up here as well (Dispute): one of the two cores repeating its own result
// does not prove the other one wrong.
#pragma once
#include "core/Common.h"
#include "engine/Verification.h"

// A job whose result is known from at least two executions.
struct RelayEntry {
  uint32_t type = 0; // resolved WorkloadType
  uint64_t seed = 0;
  int complexity = 0;
  uint64_t result = 0;
  int core = -1, lp = -1; // physical core / logical CPU that computed `result`
  // Second core: computed the same result, or (disputed) `otherResult`.
  int otherCore = -1, otherLp = -1;
  bool disputed = false;
  uint64_t otherResult = 0;
  bool confirmed = true; // `core` computed `result` more than once
  int skipCore = -1; // last core that repeated it without settling it
  uint32_t run = 0;  // contents of the table it belongs to (Reset)
};

enum class RelayVerdict {
  Agree,        // same result as the stored one
  SuspectSelf,  // this core is not reproducible, or two cores agree against it
  Disputed,     // two cores, each reproducing its own result: undecided
  SuspectFirst, // decided here: the dispute's first core was wrong
  SuspectOther, // decided here: the dispute's second core was wrong
  Confirmed,    // the first core got its disputed result again: still undecided
};

class RelayTable {
public:
  // Jobs kept per workload type, the oldest of the type dropped beyond that.
  // Counted per type so that one load type of a core's visit (core cycling
  // runs several) does not push out the jobs of another.
  static constexpr size_t kCapacity = 512;
  // Dynamic-mode spike jobs (up to 500k) are not kept: repeating one would
  // take a large part of the next core's time slot.
  static constexpr int kMaxComplexity = LIGHT_LOAD_MAX_COMPLEXITY;

  void Reset();
  // Keeps a job pair that matched, computed on logical CPUs lpA and lpB (of
  // physical cores coreA and coreB; < 0 = unknown placement, not kept).
  void Store(uint32_t type, uint64_t seed, int complexity, uint64_t result, int coreA, int lpA,
             int coreB, int lpB);
  // A pair that differed: core A computed `resultA` once, core B `resultB`
  // twice. False if no other execution can decide it (unknown or same core).
  bool Dispute(uint32_t type, uint64_t seed, int complexity, int coreA, int lpA, uint64_t resultA,
               int coreB, int lpB, uint64_t resultB);
  // Removes and returns a job of `type` that `core` has not computed yet:
  // open disputes first, then the newest. False if there is none.
  bool Take(uint32_t type, int core, RelayEntry &out);
  // The same for open disputes of any type. The first core of a dispute may
  // take it as long as it has not repeated its result.
  bool TakeDispute(int core, RelayEntry &out);
  int OpenDisputes() const { return disputes_.load(std::memory_order_relaxed); }
  // Those plus the ones a core is repeating right now or is about to open (Hold).
  int UnsettledDisputes() const { return unsettled_.load() + holds_.load(); }
  void PutBack(const RelayEntry &e) { Insert(e, false); } // the repetition was interrupted
  size_t Size();

  // True when `mine` needs a second execution on `core` before Settle.
  static bool NeedsRerun(const RelayEntry &e, int core, uint64_t mine);
  // Judges the repetition of `e` on (core, lp): first result `mine`, second
  // result `again` (pass `mine` when no rerun was needed or it was
  // interrupted) and keeps the entry where another core can still use it.
  RelayVerdict Settle(const RelayEntry &e, int core, int lp, uint64_t mine, uint64_t again);

  // Counts as an unsettled dispute while it lives: between counting an error and
  // opening its dispute the watchdog must not take the error for a settled one.
  class Hold {
  public:
    explicit Hold(RelayTable &t) : t_(t) { ++t_.holds_; }
    ~Hold() { --t_.holds_; }
    Hold(const Hold &) = delete;
    Hold &operator=(const Hold &) = delete;

  private:
    RelayTable &t_;
  };

private:
  static bool Usable(const RelayEntry &e, int core);
  // `opens`: `e` is a new dispute. Entries of an earlier run are dropped.
  void Insert(const RelayEntry &e, bool opens);
  bool Close(const RelayEntry &e); // its dispute is decided; false: of an earlier run
  void Remove(std::deque<RelayEntry>::iterator it); // caller holds mtx_
  std::mutex mtx_;
  std::deque<RelayEntry> entries_; // oldest first
  std::atomic<int> disputes_{0};   // disputed ones among them
  std::atomic<int> unsettled_{0};  // and those taken out to be repeated
  std::atomic<int> holds_{0};
  std::atomic<uint32_t> run_{0};
};

RelayTable &GlobalRelayTable();

// --stop-on-error: when the first error ends the run. A pair that differed only
// names the faulty CPU after other runs of its job, so unsettled disputes get
// `checks` watchdog checks; two cores that both repeat their result never settle.
class ErrorStop {
public:
  explicit ErrorStop(int checks) : checks_(checks) {}
  bool Due(uint64_t errors, int unsettled) { return errors && (unsettled <= 0 || ++waited_ > checks_); }

private:
  int checks_, waited_ = 0;
};
