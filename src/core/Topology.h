// Topology.h - Logical/physical CPU topology and worker-to-CPU mapping
#pragma once
#include "core/Common.h"

struct LogicalCpu {
  int lp = 0;          // OS logical processor number (global, across groups)
  int group = 0;       // Windows processor group (0 elsewhere)
  int number = 0;      // index within the group
  int core = 0;        // dense physical core index (0..cores-1)
  int smt = 0;         // SMT thread index within the core (0 = primary)
  int perfClass = 0;   // higher = faster core (Windows EfficiencyClass,
                       // Linux cpu_capacity / cpu_core vs cpu_atom)
};

struct CpuTopology {
  std::vector<LogicalCpu> cpus;     // all usable logical CPUs (affinity filtered)
  std::vector<int> workerOrder;     // index into cpus[] for each worker slot
  std::vector<int> corePrimary;     // per physical core: index into cpus[] of its
                                    // primary (smt 0) thread, ordered fastest first
  int physicalCores = 0;
  bool smt = false;
  bool hybrid = false;
  bool pinningSupported = true;
};

// Builds the worker order: fastest cores first, one thread per physical core
// before any SMT sibling, efficient cores last. Pure function (unit tested).
std::vector<int> BuildWorkerOrder(const std::vector<LogicalCpu> &cpus);
// Builds the per-core primary list in the same preference order.
std::vector<int> BuildCorePrimaryList(const std::vector<LogicalCpu> &cpus);

// Process-wide topology (detected once, thread-safe).
const CpuTopology &GetTopology();
// Pins the calling thread to the CPU assigned to worker slot `workerIdx`.
// Returns the logical processor number or -1 if pinning is unsupported.
int PinThreadToWorkerSlot(int workerIdx);
// Pins the calling thread to logical processor `lp`. False if it does not exist
// (or is outside the process affinity) or pinning is unsupported.
bool PinThreadToLp(int lp);
// Logical processor with that x86 APIC ID (hardware error reports name CPUs by
// it), -1 when unknown.
int LpOfApicId(uint32_t apicId);
// Extracts the x86 APIC ID from CPUID leaf 0xB (when supported and EBX != 0)
// or leaf 1 EBX[31:24]. Pure (unit tested).
uint32_t ApicIdFromCpuid(bool hasLeafB, uint32_t leafBEbx, uint32_t leafBEdx, uint32_t leaf1Ebx);
// Dense physical core index of logical processor `lp`, or -1 when unknown.
int CoreOfLp(int lp);
// Human-readable description, e.g. "CPU 6 (core 3, SMT 0)".
std::wstring DescribeLp(int lp);
// Size of the largest L3 cache in bytes (0 = unknown). CPUs with unequal
// caches (one CCD with stacked cache) report the larger one.
uint64_t LargestL3Bytes();
// Parses a Linux sysfs cache size string (e.g. "32768K", "96M", "1G") in bytes,
// returning 0 on empty, malformed or overflowing text. Pure (unit tested).
uint64_t ParseCacheSizeBytes(const char *text);
// One-line topology summary for logs/UI.
std::wstring TopologySummary();
// Worker slot index whose CPU is the primary thread of physical core `coreRank`
// (coreRank is the position in corePrimary). -1 if unavailable.
int WorkerSlotForCoreRank(int coreRank);
