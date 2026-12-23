// Worker.cpp - Worker threads: compute jobs with paired + golden verification,
// self-verifying decompression jobs, the I/O stream slot and RAM tester slots.
// Every role runs on its own pinned worker (one per logical CPU).
#include "engine/AuxStress.h"
#include "engine/BenchProof.h"
#include "engine/Handoff.h"
#include "engine/IoAssets.h"
#include "engine/RelayCheck.h"
#include "workloads/Decompress.h"
#include "engine/Scheduler.h"
#include "engine/StoragePrep.h"
#include "core/Topology.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <bit>

namespace {
std::wstring JobLabel(WorkloadType type, uint64_t seed, int complexity) {
  return L"[" + GetResolvedISAName(type) + L"] seed " + std::to_wstring(seed) +
         L" complexity " + std::to_wstring(complexity) + L" (repro: --repro " +
         std::to_wstring(seed) + L" " + std::to_wstring(complexity) +
         L" --isa " + ToWide(WorkloadCliName(type)) + L")";
}

// Two executions of the same job disagreed: re-run it on this core to find
// out which side is wrong.
void ResolveMismatch(WorkloadType type, const JobSpec &spec, uint64_t mine, int lp,
                     const PairPeer &peer) {
  BeginJob(type, spec.seed, spec.complexity);
  uint64_t third = RunComputeWorkload(type, spec.seed, spec.complexity);
  const bool aborted = CurrentJob().stopped || g_App.quit.load();
  std::wstring base = L"result mismatch " + JobLabel(type, spec.seed, spec.complexity) + L": " +
                      DescribeLp(lp) + L" -> " + FmtHex64(mine) + L", " +
                      DescribeLp(peer.lp) + L" -> " + FmtHex64(peer.result);
  if (aborted) {
    ReportHardwareError(ErrorSource::Cpu, -1, base + L"; re-check interrupted, culprit unknown");
  } else if (third == mine) {
    // Not proof against the peer: a faulty core can be wrong the same way every
    // time. The next cores repeat the job (SettleDisputes); two runs on one core
    // that differ leave no other suspect.
    base += L"; re-check on " + DescribeLp(lp) + L" reproduced its result";
    const int core = CoreOfLp(lp), peerCore = CoreOfLp(peer.lp);
    if (core >= 0 && core == peerCore) {
      ReportHardwareError(ErrorSource::Cpu, peer.lp, base + L" -> suspect this core");
    } else {
      // Error first: whoever settles the dispute moves it to the faulty CPU.
      const RelayTable::Hold hold(GlobalRelayTable());
      ReportHardwareError(ErrorSource::Cpu, -1,
                          base + (core >= 0 && peerCore >= 0 ? L", one of the two is wrong: other runs of the job decide"
                                                             : L", culprit unknown"));
      GlobalRelayTable().Dispute((uint32_t)type, spec.seed, spec.complexity, peerCore, peer.lp, peer.result, core,
                                 lp, mine);
    }
  } else if (third == peer.result) {
    ReportHardwareError(ErrorSource::Cpu, lp,
                        base + L"; re-check on " + DescribeLp(lp) +
                            L" matched the peer -> suspect " + DescribeLp(lp));
  } else {
    ReportHardwareError(ErrorSource::Cpu, lp,
                        base + L"; re-check on " + DescribeLp(lp) + L" gave " +
                            FmtHex64(third) + L" (non-deterministic) -> suspect " +
                            DescribeLp(lp));
  }
}

// One compute worker at a time: pairs run on one core and only agree with
// themselves. Never in the benchmark (its job sequence is the score).
bool RelayActive(int mode) {
  return mode != MODE_BENCHMARK && g_App.activeCompilers.load(std::memory_order_relaxed) == 1;
}

// Repeats a job that another core finished earlier and compares the results
// (RelayCheck.h). Returns false when the job was interrupted.
bool RepeatRelayJob(Worker &w, const RelayEntry &e, int core, int lp) {
  const WorkloadType type = (WorkloadType)e.type;
  auto interrupted = [] { return CurrentJob().stopped || g_App.quit.load(std::memory_order_relaxed); };
  BeginJob(type, e.seed, e.complexity);
  const uint64_t mine = RunComputeWorkload(type, e.seed, e.complexity);
  if (interrupted()) {
    GlobalRelayTable().PutBack(e);
    return false;
  }
  w.localShaders.fetch_add(1, std::memory_order_relaxed);
  uint64_t again = mine;
  bool cut = false;
  if (RelayTable::NeedsRerun(e, core, mine)) {
    BeginJob(type, e.seed, e.complexity);
    again = RunComputeWorkload(type, e.seed, e.complexity);
    cut = interrupted();
    if (cut) again = mine; // undecided: the next core settles it
  }
  const RelayVerdict verdict = GlobalRelayTable().Settle(e, core, lp, mine, again);
  const bool decided = verdict == RelayVerdict::SuspectFirst || verdict == RelayVerdict::SuspectOther;
  CountRelayCheck(verdict == RelayVerdict::SuspectSelf || verdict == RelayVerdict::Disputed);
  if (verdict == RelayVerdict::Agree) return true;

  std::wstring msg = L"cross-core mismatch " + JobLabel(type, e.seed, e.complexity) + L": " +
                     DescribeLp(e.lp) + L" -> " + FmtHex64(e.result) + L", ";
  if (e.otherCore >= 0)
    msg += DescribeLp(e.otherLp) + L" -> " + FmtHex64(e.disputed ? e.otherResult : e.result) + L", ";
  msg += DescribeLp(lp) + L" -> " + FmtHex64(mine);
  if (decided) { // the error itself was counted when the dispute was found
    const int suspect = verdict == RelayVerdict::SuspectFirst ? e.lp : e.otherLp;
    AttributeCpuError(suspect);
    LogErrorVerdict(suspect, L"CPU ERROR (decided): " + msg +
                                 (core == e.core ? L"; it did not get its own result again" : L"; two cores agree") +
                                 L" -> suspect " + DescribeLp(suspect));
  } else if (verdict == RelayVerdict::Confirmed) {
    LogErrorVerdict(-1, L"CPU ERROR (open): " + msg +
                            L"; both cores reproduce their own result: a third core decides");
  } else if (verdict == RelayVerdict::Disputed) {
    ReportHardwareError(ErrorSource::Cpu, -1,
                        msg + (cut ? L"; re-check interrupted" : L"; both cores reproduce their own result") +
                            L", one of the two is wrong: the next core decides");
  } else {
    ReportHardwareError(ErrorSource::Cpu, lp,
                        msg + (cut ? std::wstring(L"; re-check interrupted")
                                   : L"; re-check on " + DescribeLp(lp) + L" gave " + FmtHex64(again)) +
                            (e.otherCore >= 0 && !e.disputed ? L", two other cores agree" : L"") +
                            L" -> suspect " + DescribeLp(lp));
  }
  return !cut;
}

// Single-core loads: repeats one stored job of another core.
bool RunRelayCheck(Worker &w, WorkloadType type, int lp) {
  const int core = CoreOfLp(lp);
  RelayEntry e;
  return !GlobalRelayTable().Take((uint32_t)type, core, e) || RepeatRelayJob(w, e, core, lp);
}

// Any load: repeats the job of an open dispute if this core can decide it.
bool SettleDispute(Worker &w, int lp) {
  if (GlobalRelayTable().OpenDisputes() <= 0) return true;
  const int core = CoreOfLp(lp);
  RelayEntry e;
  return !GlobalRelayTable().TakeDispute(core, e) || RepeatRelayJob(w, e, core, lp);
}

} // namespace

std::wstring DescribeWorkerJob(const Worker &w) {
  const int type = w.jobWorkload.load();
  const uint64_t seed = w.jobSeed.load();
  const int complexity = w.jobComplexity.load();
  if (type >= WL_SCALAR && type < JOB_WORKLOAD_DECOMPRESS)
    return JobLabel((WorkloadType)type, seed, complexity);
  return ToWide(WorkloadCliName(type)) + L" seed " + std::to_wstring(seed);
}

uint64_t GoldenInterval(int mode, int activeComputeWorkers, int type) {
  uint64_t jobs;
  switch (mode) {
  case MODE_CORE_CYCLE: jobs = 8; break; // single thread: pairs share a core
  case MODE_BENCHMARK: jobs = 64; break;
  case MODE_DYNAMIC:
    // 1-2 compute threads (light-load / single-core phases): pairs mostly run
    // on the same core, so deterministic per-core faults need golden checks.
    jobs = activeComputeWorkers <= 2 ? 8 : 128;
    break;
  default: jobs = 128; break;
  }
  // The scalar-sim golden job is ~1.4 benchmark jobs (every size class plus
  // spilling), the synthetic ones ~7% of a job: the sim check runs 4x less
  // often, 8x in the benchmark (512 jobs: ~0.28% of the scored time).
  if (type == WL_SCALAR_SIM) jobs *= mode == MODE_BENCHMARK ? 8 : 4;
  return jobs;
}

namespace {

// --test-fault: one fault in the first compute job that finishes. The crash hits
// every worker, as on an unstable system: the first report must stay complete.
void InjectTestFault(uint64_t &result) {
  static std::atomic<bool> done{false};
  if (g_RunOpts.testFault == TestFault::NoEventLog) return; // not a fault of a job (WheaMonitor.cpp)
  if (done.exchange(true) && g_RunOpts.testFault != TestFault::Crash) return;
  g_App.Log(L"Test fault injected (--test-fault)");
  switch (g_RunOpts.testFault) {
  case TestFault::Crash: *reinterpret_cast<volatile int *>((uintptr_t)0x10) = 1; break;
  case TestFault::Hang:
    for (;;) std::this_thread::sleep_for(std::chrono::milliseconds(50)); // never polls for a stop
  case TestFault::Endless: // polls, but has far more to do than intended
    while (!StopRequested()) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    break;
  case TestFault::WrongResult: result ^= 1; break;
  case TestFault::NoEventLog:
  case TestFault::None: break;
  }
}

void RunComputeJob(int idx, Worker &w, int lp) {
  // Revoked admission: take no job from the stream (its partner would wait).
  if (!JobAdmitted()) return;
  const int mode = g_App.mode.load(std::memory_order_relaxed);
  const WorkloadType type = mode == MODE_COMPILE ? WL_SCALAR_SIM : ActiveComputeWorkload();
  const JobSpec spec = NextComputeJob(
      mode, MaxJobComplexity(mode, g_App.activeCompilers.load(std::memory_order_relaxed)));

  BeginJob(type, spec.seed, spec.complexity);
  uint64_t result = RunComputeWorkload(type, spec.seed, spec.complexity);
  if (CurrentJob().stopped || g_App.quit.load(std::memory_order_relaxed)) {
    CountComputeAborted();
    GlobalPairTable().Cancel(spec); // the partner's result can never be compared
    return; // partial result: neither counted nor verified
  }
  if (g_RunOpts.testFault != TestFault::None) [[unlikely]]
    InjectTestFault(result);

  w.localShaders.fetch_add(1, std::memory_order_relaxed);
  const uint64_t count = ++w.streamJobs; // golden cadence: cross-core repeats do not shift it
  if (mode == MODE_BENCHMARK) // every counted benchmark job enters the work proof
    ProofRecord(spec.run, (uint32_t)type, spec.seq, result);

  PairPeer peer;
  const PairOutcome outcome =
      GlobalPairTable().Submit((uint32_t)type, spec, result, idx, lp, &peer);
  if (outcome == PairOutcome::Match || outcome == PairOutcome::Mismatch)
    CountPairPlacement(lp, peer.lp);
  if (outcome == PairOutcome::Mismatch)
    ResolveMismatch(type, spec, result, lp, peer);
  if (outcome != PairOutcome::Mismatch && !SettleDispute(w, lp)) return;
  if (outcome == PairOutcome::Match && RelayActive(mode)) {
    GlobalRelayTable().Store((uint32_t)type, spec.seed, spec.complexity, result, CoreOfLp(peer.lp),
                             peer.lp, CoreOfLp(lp), lp);
    if (!RunRelayCheck(w, type, lp)) return;
  }

  // Periodic golden-value check: catches faults that hit every core the same
  // way (and single-thread modes where pairs run on one core).
  if (g_Golden.initialized.load(std::memory_order_acquire) &&
      (count % GoldenInterval(mode, g_App.activeCompilers.load(std::memory_order_relaxed), type)) ==
          0) {
    const GoldenInput in = GoldenInputFor(type);
    BeginJob(type, in.seed, in.complexity);
    uint64_t got = RunComputeWorkload(type, in.seed, in.complexity);
    if (CurrentJob().stopped || g_App.quit.load(std::memory_order_relaxed))
      return;
    const uint64_t expected = g_Golden.values[type];
    CountGoldenCheck(got != expected);
    if (got != expected) {
      ReportHardwareError(ErrorSource::Cpu, lp,
                          L"golden value mismatch [" + GetResolvedISAName(type) + L"] on " +
                              DescribeLp(lp) + L": expected " + FmtHex64(expected) +
                              L", got " + FmtHex64(got) + L" (worker " +
                              std::to_wstring(idx) + L")");
    }
  }
}

// One handoff of the frame load (Handoff.h): check what the previous core
// wrote, repeat its job or compute a new one, rewrite the packet, pass it on.
void RunHandoffJob(int idx, Worker &w, int lp) {
  BeginJob(JOB_WORKLOAD_HANDOFF, 0, 0);
  if (!JobAdmitted()) return;
  const uint32_t gen = CurrentJob().gen;
  // Place first, then the ring: an assignment newer than `gen` is published after
  // its ring, so the lookup for `gen` finds nothing then.
  const int member =
      HandoffMemberOf(idx, WorkAssignment::Unpack(g_App.assignment.load(std::memory_order_acquire)));
  const std::shared_ptr<HandoffRing> ring = HandoffRingFor(gen); // kept alive while a packet is held
  HandoffPacket *const p = ring ? ring->Take(member, g_App.workGen, gen) : nullptr;
  if (!p) {
    WaitForAssignmentChange(w, gen); // returns at once unless this window has no place for it
    return;
  }
  const HandoffCheck c = CheckHandoffPacket(*p);
  CountHandoff(p->words * sizeof(uint64_t));
  if (c.badWords) {
    ReportHardwareError(
        ErrorSource::Cpu, -1,
        L"core-to-core handoff: " + std::to_wstring(c.badWords) + L" wrong words in a packet of " +
            FmtBytes(p->words * sizeof(uint64_t)) + L" written by " +
            (p->writerLp >= 0 ? DescribeLp(p->writerLp) : std::wstring(L"the control thread")) +
            L", read by " + DescribeLp(lp) + L": word " + std::to_wstring(c.first.index - p->base) +
            L" expected " + FmtHex64(c.first.expected) + L" got " + FmtHex64(c.first.actual) +
            (c.stale ? L" (content of the previous handoff: stale cache data)" : L"") +
            (c.cleared ? L"; a second read was right" : L"") +
            L" -> caches, core interconnect or one of the two cores");
  }
  const auto interrupted = [] { return CurrentJob().stopped || g_App.quit.load(std::memory_order_relaxed); };
  if (p->jobPending) {
    const WorkloadType type = (WorkloadType)p->jobType;
    BeginJob(type, p->jobSeed, p->jobComplexity);
    const uint64_t mine = RunComputeWorkload(type, p->jobSeed, p->jobComplexity);
    p->jobPending = false;
    if (!interrupted()) {
      CountHandoffJob();
      JobSpec spec;
      spec.seed = p->jobSeed;
      spec.complexity = p->jobComplexity;
      if (mine != p->jobResult) ResolveMismatch(type, spec, mine, lp, PairPeer{-1, p->jobLp, p->jobResult});
    }
  } else {
    p->jobType = (uint32_t)ActiveComputeWorkload();
    p->jobSeed = Mix64(HandoffSeed(p->seed, p->generation));
    p->jobComplexity = 50 << ((p->jobSeed >> 7) & 3); // about 0.1 to 1 ms
    BeginJob((int)p->jobType, p->jobSeed, p->jobComplexity);
    p->jobResult = RunComputeWorkload((WorkloadType)p->jobType, p->jobSeed, p->jobComplexity);
    p->jobLp = lp;
    p->jobPending = !interrupted();
  }
  AdvanceHandoffPacket(*p, lp);
  ring->Pass(p);
}

// `datasets` counts the corpora this worker has built. The seed follows it and
// not the number of jobs, so jobs revoked before or during a rebuild (dynamic
// mode) never skip the fixed corpus.
void RunDecompJob(int idx, int lp, uint64_t &datasets, int workload = JOB_WORKLOAD_DECOMPRESS,
                  DecompPassHook hook = nullptr, void *hookCtx = nullptr) {
  const bool isolated = g_App.mode == MODE_DECOMPRESS;
  const uint64_t seed = DecompDatasetSeed(idx, datasets, g_RunOpts.decompSeed);
  const int complexity = 12000;
  BeginJob(workload, seed, complexity);
  if (!JobAdmitted()) return;
  DecompressJobResult r = RunDecompressJob(seed, complexity, hook, hookCtx, isolated);
  if (r.rebuilt) ++datasets;
  CountDecompPasses(r);
  static std::atomic<bool> s_described{false};
  if (r.rebuilt && !s_described.exchange(true, std::memory_order_relaxed)) {
    g_App.Log(L"Decompression: " + FmtBytes(kDecompDatasetBytes) + L" datasets in " +
              std::to_wstring(kDecompChunks) + L" LZH chunks (Huffman literals/tokens, offsets up to " +
              FmtBytes(LZH_WINDOW + 1) + L"), regenerated every 4 jobs; first: " +
              FmtBytes(r.compressedBytes) + L" compressed, " + std::to_wstring(r.farMatches) +
              L" far matches, " + std::to_wstring(std::popcount(r.profileMask)) + L"/4 profiles (worker " +
              std::to_wstring(idx) + L")");
  }
  if (r.failures) {
    const int suspect = DecompSuspectLp(r, lp);
    ReportHardwareError(ErrorSource::Cpu, suspect,
                        L"decompression output mismatch on " + DescribeLp(lp) + L": " +
                            std::to_wstring(r.failures) + L"/" + std::to_wstring(r.passes) +
                            L" passes wrong (corpus seed " + std::to_wstring(r.datasetSeed) +
                            L", chunk " + std::to_wstring(r.firstChunk) + L", hash " +
                            FmtHex64(r.firstBadHash) + L", expected " + FmtHex64(r.expectedHash) +
                            L"; " + ToWide(DecompFaultName(r.firstFault)) +
                            (r.referenceCorrupt ? L"; original copy also changed in memory" : L"") +
                            (suspect < 0 ? L" -> CPU caches, this core or RAM" : L"") +
                            L", worker " + std::to_wstring(idx) + L")");
  }
}
void ServiceIoStream(void *io) { static_cast<IoStreamer *>(io)->Service(false); }

// Stream slot: decompression (asset decode) with the I/O streamer serviced
// after every pass, so up to IO_QUEUE_DEPTH uncached reads stay in flight while
// this core decodes; the worker never parks waiting for the device.
void RunStreamJob(int idx, Worker &w, int lp, uint64_t &datasets) {
  std::unique_lock<std::mutex> lk(IoStreamMutex());
  // ReleaseAuxResources withdraws the role before taking this lock.
  if (RoleOf(idx, WorkAssignment::Unpack(g_App.assignment.load(std::memory_order_acquire))) !=
      WorkerRole::Stream)
    return;
  IoStreamer &io = GlobalIoStreamer();
  if (!io.Configured()) {
    const uint64_t bytes =
        std::max<uint64_t>(16ull << 20, g_RunOpts.ioBytes) & ~(uint64_t)(IO_CHUNK_SIZE - 1);
    io.Configure(IoTempFilePath(L"io"), bytes, Mix64(GetTick() ^ 0x494F5445ull),
                 g_RunOpts.ioDepth ? g_RunOpts.ioDepth : IO_QUEUE_DEPTH,
                 g_RunOpts.ioReadOnly ? 0 : IO_WRITE_BUDGET_PER_HOUR);
    g_App.Log(L"I/O streamer: started on worker " + std::to_wstring(idx) + L" (" +
              DescribeLp(lp) + L"), writing " + FmtBytes(bytes) +
              L" pattern file between decompression passes");
  }
  const bool ioUsable = !io.Stats().disabled;
  if (!g_RunOpts.noDecomp) {
    RunDecompJob(idx, lp, datasets, JOB_WORKLOAD_STREAM, ioUsable ? ServiceIoStream : nullptr, &io);
    return;
  }
  // --no-decompress: no decode filler, so the worker waits on its own reads.
  if (!ioUsable) {
    lk.unlock();
    RunComputeJob(idx, w, lp);
    return;
  }
  BeginJob(JOB_WORKLOAD_STREAM, 0, 0);
  for (int i = 0; i < 64 && !StopRequested() && !io.Stats().disabled; ++i)
    io.Service(true);
}

bool RunStorageOnly(int idx, int count) {
  BeginJob(JOB_WORKLOAD_STREAM, 0, 0);
  if (!JobAdmitted()) return true;
  // Split the configured file size and hourly write budget across the
  // workers. Each owns its file and queue through completion and cleanup.
  const uint64_t chunks = std::max<uint64_t>(g_RunOpts.ioBytes / IO_CHUNK_SIZE, count);
  const uint64_t bytes = (chunks / count + ((uint64_t)idx < chunks % count)) * IO_CHUNK_SIZE;
  const uint64_t budget = g_RunOpts.ioReadOnly ? 0 : IO_WRITE_BUDGET_PER_HOUR / count;
  const int depth = g_RunOpts.ioDepth ? g_RunOpts.ioDepth : std::max(IO_QUEUE_DEPTH, IO_DEPTH_PER_WORKER * count);
  // Most of the file holds compressed blocks: reading and comparing alone needs
  // a few percent of the CPU even at the full speed of an NVMe drive.
  const uint64_t assetBytes = g_RunOpts.noDecomp ? 0 : IoAssetBytesFor(bytes);
  const std::wstring tag = L"io_" + std::to_wstring(idx);
  IoStreamer io;
  io.Configure(IoTempFilePath(tag.c_str()), bytes - assetBytes, Mix64(GetTick() ^ (uint64_t)idx),
               std::max(1, depth / count + (idx < depth % count)), budget, assetBytes);
  g_App.Log(L"I/O stress worker " + std::to_wstring(idx) + L"/" + std::to_wstring(count) +
            L": " + FmtBytes(bytes) + L" scratch file");
  // The run time starts when every worker got past this (Watchdog).
  while (!StopRequested() && !io.Stats().ready && !io.Stats().disabled) {
    io.Service(true);
    GlobalStoragePrep().Step();
  }
  GlobalStoragePrep().FileReady();
  while (!StopRequested() && !io.Stats().disabled) io.Service(true);
  const bool usable = !io.Stats().disabled;
  io.Shutdown();
  return usable;
}
} // namespace

void WorkerThread(int idx) {
  const int lp = PinThreadToWorkerSlot(idx);
  DisablePowerThrottling(); // pinned first: on Linux it applies to the CPU it runs on
  SetFpuFlushMode();
  Worker &w = *g_Workers[(size_t)idx];
  w.lp = lp;
  JobContext &ctx = CurrentJob();
  ctx.worker = idx;
  ctx.lp = lp;
  ctx.preemptible = true;
  ctx.slot = &w;

  uint64_t decompDatasets = 0;
  while (true) {
    uint32_t gen = 0;
    WorkerRole role = WaitForRole(idx, w, &gen);
    if (role == WorkerRole::Idle) break; // terminating
    // Jobs revalidate this admission in BeginJob: a pause or role change
    // published after WaitForRole is honored before any work runs.
    AdmitWork(role, gen);
    switch (role) {
    case WorkerRole::Compute: RunComputeJob(idx, w, lp); break;
    case WorkerRole::Handoff: RunHandoffJob(idx, w, lp); break;
    case WorkerRole::Stream:
      if (g_App.mode == MODE_STORAGE) {
        const WorkAssignment assignment = WorkAssignment::Unpack(g_App.assignment.load());
        if (assignment.io && !RunStorageOnly(idx, assignment.io))
          WaitForAssignmentChange(w, gen);
      } else {
        RunStreamJob(idx, w, lp, decompDatasets);
      }
      break;
    case WorkerRole::Ram: {
      const WorkAssignment assignment = WorkAssignment::Unpack(g_App.assignment.load());
      const bool isolated = g_App.mode == MODE_RAM;
      const int count = RamPoolTesters();
      if (!RunRamTesterSlice(idx, RamPoolIndexOf(idx, assignment, count), count)) {
        if (isolated) WaitForAssignmentChange(w, gen);
        else RunComputeJob(idx, w, lp);
      }
      break;
    }
    default: RunDecompJob(idx, lp, decompDatasets); break;
    }
  }
  ctx.slot = nullptr;
  ReportWorkerStopped(w);
}
