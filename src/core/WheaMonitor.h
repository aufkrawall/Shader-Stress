// WheaMonitor.h - Hardware errors that Windows itself reported (WHEA-Logger
// events of the System log): corrected machine checks, memory and PCIe errors.
// Corrected errors leave every result right, so the verification never sees
// them, yet they are often the first sign of an unstable fabric, cache or
// memory setting. They are logged and shown, never counted as verification
// errors: some PCIe devices report corrected errors on healthy systems.
#pragma once
#include "core/Common.h"
#include <map>

enum class WheaKind { Cpu, Memory, Pcie, Other };
struct WheaEvent {
  int id = 0;             // event ID (18 / 19: fatal / corrected machine check)
  bool corrected = false; // level "warning"; otherwise an uncorrected error
  WheaKind kind = WheaKind::Other;
  std::wstring detail;    // selected fields, "ApicId 0x3, MCABank 5"
  int64_t apicId = -1;    // CPU that reported it, -1 = not named
};
// Reads the event XML. Only a fixed list of hardware fields is taken (the XML
// also names the computer and user account). False: not a warning or error.
bool ParseWheaEvent(const std::wstring &xml, WheaEvent &out);

// Adds the logical CPU behind the event's APIC ID to `detail`.
void NameWheaCpu(WheaEvent &e);
enum class WheaLevels { All, Uncorrected, Corrected };
// Query for the warnings (corrected) and errors of the hardware error log since
// `sinceEpochSec` (0 = all). Pure (unit tested).
std::wstring WheaQuery(uint64_t sinceEpochSec, WheaLevels levels = WheaLevels::All);
// What that log holds since then in one sentence, empty when nothing. A fatal
// CPU error is only written after the restart it caused.
std::wstring DescribeWheaSince(uint64_t sinceEpochSec);
// Formats parsed WHEA events (oldest first) into one summary sentence: names two
// different ones, the newest uncorrected errors before corrected ones. `more...`:
// not all of that kind were read. Pure (unit tested).
std::wstring FormatWheaSummary(const std::vector<WheaEvent> &events, bool moreUncorrected = false,
                               bool moreCorrected = false);

// Counts events and decides which are worth a log line.
class WheaLog {
public:
  static constexpr size_t kMaxDistinct = 32;
  // Log line for `e`, or empty: an identical event is logged at its 1st, 10th,
  // 100th... occurrence, and at most kMaxDistinct different ones are listed,
  // corrected and uncorrected ones apart.
  std::wstring Add(const WheaEvent &e);
  uint64_t Corrected() const { return corrected_; }
  uint64_t Uncorrected() const { return uncorrected_; }
  uint64_t CpuOrMemory() const { return cpuOrMemory_; }

private:
  std::map<std::wstring, uint64_t> seen_[2]; // corrected, uncorrected
  uint64_t corrected_ = 0, uncorrected_ = 0, cpuOrMemory_ = 0;
};

// Pull subscription to an event log channel. No thread and no waiting: Poll
// returns the events that arrived since the last call. Windows only.
class EventLogReader {
public:
  // `history` starts at the oldest stored event instead of new ones.
  EventLogReader(const wchar_t *channel, const wchar_t *query, bool history);
  ~EventLogReader();
  EventLogReader(const EventLogReader &) = delete;
  EventLogReader &operator=(const EventLogReader &) = delete;
  bool Available() const;
  std::wstring Problem() const; // why it is not available
  std::vector<std::wstring> Poll(size_t maxEvents = 64); // event XML, oldest first

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Why hardware errors cannot be watched on this computer, empty when they can.
std::wstring WheaProblem();
// The process-wide monitor, driven by the watchdog thread.
void StartWheaMonitor();
void PollWheaMonitor();
void DrainWheaMonitor(); // discards idle events while stopped
void StopWheaMonitor(bool pollFinal = true);
void ResetWheaCounts(); // run start
// CPU and memory errors among them (--stop-on-whea; PCIe devices report
// corrected errors on healthy systems too).
uint64_t WheaCpuOrMemoryErrors();
// "2 corrected, 0 uncorrected", or empty when Windows reported nothing.
std::wstring FormatWheaCounts();
