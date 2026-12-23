// RunJournal.h - What the run is doing right now, in memory (error messages,
// crash reports) and in a small file on disk that survives a freeze or reboot.
//
// The file exists only while a run is active and is written through to the
// drive whenever the load changes. A file left behind means the last run was
// not stopped: the next start says so and names the load and CPU of its last
// entry. The running program keeps the file locked, so a second instance in
// the same folder never mistakes it for a leftover.
#pragma once
#include "core/Common.h"

struct JournalRecord {
  std::wstring load;       // e.g. "Dynamic, phase 9/16 (...), CPU 6 (core 3, SMT 0)"
  uint64_t elapsedSec = 0; // time into the run at the last entry
  uint64_t errors = 0;     // errors counted by then
  uint64_t epochSec = 0;   // wall clock of the last entry
};

// One line of text per field, padded to a fixed size (one drive sector), so an
// entry replaces the previous one with a single write. Pure (unit tested).
constexpr size_t JOURNAL_BYTES = 512;
std::string FormatJournal(const JournalRecord &r);
std::optional<JournalRecord> ParseJournal(const std::string &text);
// Notice for a record left behind; `bootEpochSec` = when the system started
// (0 = unknown). Pure (unit tested).
std::wstring DescribeUnfinishedRun(const JournalRecord &r, uint64_t bootEpochSec);

// Program start, before the log file is opened: picks up the file of a run that
// was never stopped. Its log is kept as ShaderStress-previous.log. False: another
// program is running a test in this folder right now.
bool JournalCheckPreviousRun();
// Which log file this start writes. The last log is kept as
// ShaderStress-previous.log when it holds errors: the next start (the --repro
// line of the error, for example) used to delete that evidence. Next to a
// running test (`alone` false) a second file is used, its log stays untouched;
// that file is always continued: a third program may be writing it right now.
struct LogPlan {
  const char *file = "ShaderStress.log";
  bool append = false; // keep what the file holds
  std::wstring note;
};
LogPlan PrepareLog(bool alone);
// Atomically moves `from` onto `to` without removing `to` first if the move
// fails (e.g. `from` is missing or held open by another process). Unit tested.
bool KeepLogFile(const char *from, const char *to);
// True when a log holds a verification error, a crash or a hardware error that
// Windows reported. Pure (unit tested).
bool LogHasEvidence(std::istream &log);
// Notice about that run; empty when there is none or a new run was started.
std::wstring PreviousRunNotice();

// Run start / end (idempotent). Between them every RunContextSet is on disk.
void JournalBegin();
void JournalEnd();
// Watchdog, several times per second: keeps time and error count of the entry
// current in loads that never change (steady, benchmark, long core visits).
void JournalRefresh();
// True when an entry written `sinceMs` ago is too old: after 10 s, after one
// second when `errors` differs from the `written` count. Pure (unit tested).
bool JournalDue(uint64_t sinceMs, uint64_t errors, uint64_t written);

// The current load in words. `detail` (phase, core) is prefixed with the mode.
void RunContextSet(const std::wstring &detail);
std::wstring RunContextText();
// Same as UTF-8 in a static buffer (crash path: no locks, no allocation).
const char *RunContextForCrash();
// Crash path: the crash report replaces the notice at the next start.
void JournalDropForCrash();
