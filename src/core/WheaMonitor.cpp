// WheaMonitor.cpp - Event log subscription, event parsing and counters
// (WheaMonitor.h).
#include "core/WheaMonitor.h"
#include "core/Topology.h"
#include <cerrno>
#include <climits>
#include <ctime>
#ifdef PLATFORM_WINDOWS
#include <winevt.h>
#endif

namespace {
// Text between `open...>` and the next '<', searching from the start.
std::wstring ElementText(const std::wstring &xml, const std::wstring &open) {
  size_t at = xml.find(open);
  if (at == std::wstring::npos) return {};
  at = xml.find(L'>', at + open.size() - 1);
  if (at == std::wstring::npos || xml[at - 1] == L'/') return {};
  const size_t end = xml.find(L'<', ++at);
  return end == std::wstring::npos ? std::wstring() : xml.substr(at, end - at);
}

std::wstring DataField(const std::wstring &xml, const std::wstring &name) {
  for (const wchar_t quote : {L'\'', L'"'}) {
    std::wstring v = ElementText(xml, L"<Data Name=" + std::wstring(1, quote) + name + quote + L">");
    if (v.empty()) continue;
    // Numbers and short identifiers only: log lines stay one line.
    v.resize(std::min<size_t>(v.size(), 40));
    for (wchar_t &c : v)
      if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z'))) c = L'_';
    return v;
  }
  return {};
}

int ToInt(const std::wstring &s) {
  int v = 0;
  for (const wchar_t c : s) {
    if (c < L'0' || c > L'9' || v > 100000) return -1;
    v = v * 10 + (c - L'0');
  }
  return s.empty() ? -1 : v;
}

const wchar_t *KindName(WheaKind k) {
  switch (k) {
  case WheaKind::Cpu: return L"CPU";
  case WheaKind::Memory: return L"memory";
  case WheaKind::Pcie: return L"PCIe";
  case WheaKind::Other: break;
  }
  return L"hardware";
}

// "corrected CPU error (event 19, ApicId 0x3, MCABank 5)"
std::wstring EventText(const WheaEvent &e) {
  return std::wstring(e.corrected ? L"corrected " : L"uncorrected ") + KindName(e.kind) + L" error (event " +
         std::to_wstring(e.id) + (e.detail.empty() ? std::wstring() : L", " + e.detail) + L")";
}

const wchar_t *Channel() {
  return g_RunOpts.testFault == TestFault::NoEventLog ? L"ShaderStress-NoSuchLog" : L"System";
}

std::mutex s_mtx; // guards s_log (watchdog writes, GUI / CLI read)
WheaLog s_log;
std::unique_ptr<EventLogReader> s_reader; // watchdog thread only
} // namespace

bool ParseWheaEvent(const std::wstring &xml, WheaEvent &out) {
  out = WheaEvent{};
  out.id = ToInt(ElementText(xml, L"<EventID"));
  const int level = ToInt(ElementText(xml, L"<Level>"));
  if (out.id < 0 || level < 1 || level > 3) return false; // informational
  out.corrected = level == 3;
  static const wchar_t *const kCpu[] = {L"ApicId", L"MCABank", L"MciStat", L"MciAddr", L"ErrorType"};
  static const wchar_t *const kMemory[] = {L"Node", L"Card", L"Module", L"Bank", L"Row", L"Column", L"ErrorType"};
  static const wchar_t *const kPcie[] = {L"Bus", L"Device", L"Function", L"VendorID", L"DeviceID",
                                         L"UncorrectableErrorStatus", L"CorrectableErrorStatus"};
  auto take = [&](const auto &names) {
    for (const wchar_t *name : names) {
      const std::wstring v = DataField(xml, name);
      if (v.empty()) continue;
      if (!out.detail.empty()) out.detail += L", ";
      out.detail += std::wstring(name) + L" " + v;
    }
  };
  if (!DataField(xml, L"MCABank").empty() || !DataField(xml, L"ApicId").empty()) {
    out.kind = WheaKind::Cpu;
    take(kCpu);
    const std::string id = ToNarrow(DataField(xml, L"ApicId"));
    if (!id.empty()) {
      const bool hex = id.size() > 2 && id[0] == '0' && (id[1] == 'x' || id[1] == 'X');
      char *end = nullptr;
      errno = 0;
      const unsigned long long v = strtoull(id.c_str(), &end, hex ? 16 : 10);
      if (errno == 0 && end != id.c_str() && *end == '\0' && v <= UINT32_MAX) out.apicId = (int64_t)v;
    }
  } else if (!DataField(xml, L"PhysicalAddress").empty() || !DataField(xml, L"Module").empty() ||
             !DataField(xml, L"Card").empty()) {
    out.kind = WheaKind::Memory;
    take(kMemory);
  } else if (!DataField(xml, L"CorrectableErrorStatus").empty() ||
             !DataField(xml, L"UncorrectableErrorStatus").empty() ||
             !DataField(xml, L"VendorID").empty()) {
    out.kind = WheaKind::Pcie;
    take(kPcie);
  }
  return true;
}

void NameWheaCpu(WheaEvent &e) {
  if (e.apicId < 0) return;
  const int lp = LpOfApicId((uint32_t)e.apicId);
  if (lp < 0) return;
  const std::wstring cpu = DescribeLp(lp);
  if (e.detail.rfind(L"ApicId ", 0) == 0) {
    const size_t comma = e.detail.find(L',');
    if (comma == std::wstring::npos) e.detail += L" = " + cpu;
    else e.detail.insert(comma, L" = " + cpu);
  } else {
    e.detail += (e.detail.empty() ? L"" : L", ") + cpu;
  }
}

std::wstring WheaQuery(uint64_t sinceEpochSec, WheaLevels levels) {
  std::wstring time;
  if (sinceEpochSec) {
    const time_t t = (time_t)sinceEpochSec;
    std::tm utc{};
#ifdef PLATFORM_WINDOWS
    if (gmtime_s(&utc, &t) != 0) return WheaQuery(0, levels);
#else
    if (!gmtime_r(&t, &utc)) return WheaQuery(0, levels);
#endif
    char text[40];
    strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%S.000Z", &utc);
    time = L" and TimeCreated[@SystemTime>='" + ToWide(text) + L"']";
  }
  const wchar_t *const level = levels == WheaLevels::All           ? L"(Level=1 or Level=2 or Level=3)"
                               : levels == WheaLevels::Uncorrected ? L"(Level=1 or Level=2)"
                                                                   : L"(Level=3)";
  return std::wstring(L"*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and ") + level + time + L"]]";
}

std::wstring FormatWheaSummary(const std::vector<WheaEvent> &events, bool moreUncorrected, bool moreCorrected) {
  if (events.empty()) return {};
  size_t uncorrected = 0;
  std::vector<std::wstring> named;
  auto name = [&](const WheaEvent &e) {
    const std::wstring text = EventText(e);
    if (named.size() < 2 && std::find(named.begin(), named.end(), text) == named.end()) named.push_back(text);
  };
  // A fatal error is logged last, after the restart it caused.
  for (size_t i = events.size(); i-- > 0;)
    if (!events[i].corrected) ++uncorrected, name(events[i]);
  for (const WheaEvent &e : events)
    if (e.corrected) name(e);
  auto count = [](size_t n, bool more) { return (more ? L"at least " : L"") + std::to_wstring(n); };
  std::wstring text = L"Since that run started, Windows logged " + count(uncorrected, moreUncorrected) +
                      L" uncorrected and " + count(events.size() - uncorrected, moreCorrected) +
                      L" corrected hardware errors: ";
  for (size_t i = 0; i < named.size(); ++i) text += (i ? L"; " : L"") + named[i];
  return text + L".";
}

std::wstring DescribeWheaSince(uint64_t sinceEpochSec) {
#ifdef PLATFORM_WINDOWS
  std::vector<WheaEvent> parsed;
  // Each kind on its own: a flood of corrected errors must not use up the limit
  // before the fatal one is reached. True when there are more than the limit.
  auto read = [&](WheaLevels levels, int batches) {
    EventLogReader reader(L"System", WheaQuery(sinceEpochSec, levels).c_str(), true);
    for (int batch = 0; batch < batches; ++batch) {
      const std::vector<std::wstring> events = reader.Poll(64);
      for (const std::wstring &xml : events) {
        WheaEvent e;
        if (!ParseWheaEvent(xml, e)) continue;
        NameWheaCpu(e);
        parsed.push_back(std::move(e));
      }
      if (events.size() < 64) return false;
    }
    return !reader.Poll(1).empty();
  };
  const bool moreUncorrected = read(WheaLevels::Uncorrected, 256);
  const bool moreCorrected = read(WheaLevels::Corrected, 16);
  return FormatWheaSummary(parsed, moreUncorrected, moreCorrected);
#else
  (void)sinceEpochSec;
  return {};
#endif
}

std::wstring WheaLog::Add(const WheaEvent &e) {
  ++(e.corrected ? corrected_ : uncorrected_);
  cpuOrMemory_ += e.kind == WheaKind::Cpu || e.kind == WheaKind::Memory;
  const std::wstring what = EventText(e);
  auto &seen = seen_[!e.corrected];
  auto it = seen.find(what);
  if (it == seen.end()) {
    if (seen.size() >= kMaxDistinct) return {};
    it = seen.emplace(what, 0).first;
  }
  const uint64_t n = ++it->second;
  uint64_t p = 1;
  while (p < n) p *= 10;
  if (p != n) return {};
  return L"WHEA: Windows reported a " + what + (n > 1 ? L", " + std::to_wstring(n) + L" times" : std::wstring());
}

#ifdef PLATFORM_WINDOWS
// wevtapi.dll is loaded on demand: a missing event log only disables this.
struct EventLogReader::Impl {
  HMODULE dll = nullptr;
  HANDLE signal = nullptr;
  EVT_HANDLE sub = nullptr;
  decltype(&EvtSubscribe) subscribe = nullptr;
  decltype(&EvtNext) next = nullptr;
  decltype(&EvtRender) render = nullptr;
  decltype(&EvtClose) close = nullptr;
  std::wstring problem;

  template <class F>
  void Load(F &f, const char *name) {
    f = reinterpret_cast<F>(reinterpret_cast<void *>(GetProcAddress(dll, name)));
  }
  std::wstring Xml(EVT_HANDLE event) const {
    DWORD used = 0, props = 0;
    render(nullptr, event, EvtRenderEventXml, 0, nullptr, &used, &props);
    if (used == 0 || used > (1u << 20)) return {};
    std::wstring text(used / sizeof(wchar_t) + 1, L'\0');
    if (!render(nullptr, event, EvtRenderEventXml, (DWORD)(text.size() * sizeof(wchar_t)), text.data(), &used,
                &props))
      return {};
    text.resize(wcsnlen(text.c_str(), text.size()));
    return text;
  }
};

EventLogReader::EventLogReader(const wchar_t *channel, const wchar_t *query, bool history)
    : impl_(std::make_unique<Impl>()) {
  Impl &m = *impl_;
  m.dll = LoadLibraryExW(L"wevtapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (m.dll) {
    m.Load(m.subscribe, "EvtSubscribe");
    m.Load(m.next, "EvtNext");
    m.Load(m.render, "EvtRender");
    m.Load(m.close, "EvtClose");
  }
  if (!m.subscribe || !m.next || !m.render || !m.close) {
    m.problem = L"event log functions missing";
    return;
  }
  m.signal = CreateEventW(nullptr, TRUE, TRUE, nullptr); // manual reset, first Poll looks once
  if (m.signal)
    m.sub = m.subscribe(nullptr, m.signal, channel, query, nullptr, nullptr, nullptr,
                        history ? EvtSubscribeStartAtOldestRecord : EvtSubscribeToFutureEvents);
  if (!m.sub) m.problem = L"error " + std::to_wstring(GetLastError());
}

EventLogReader::~EventLogReader() {
  if (impl_->sub) impl_->close(impl_->sub);
  if (impl_->signal) CloseHandle(impl_->signal);
  if (impl_->dll) FreeLibrary(impl_->dll);
}

bool EventLogReader::Available() const { return impl_->sub != nullptr; }

std::vector<std::wstring> EventLogReader::Poll(size_t maxEvents) {
  std::vector<std::wstring> out;
  Impl &m = *impl_;
  if (!m.sub || WaitForSingleObject(m.signal, 0) != WAIT_OBJECT_0) return out;
  // Reset first: an event arriving while the queue is drained signals again.
  ResetEvent(m.signal);
  while (out.size() < maxEvents) {
    EVT_HANDLE event = nullptr;
    DWORD got = 0;
    if (!m.next(m.sub, 1, &event, 0, 0, &got) || got == 0) return out;
    out.push_back(m.Xml(event));
    m.close(event);
  }
  SetEvent(m.signal); // more may be waiting
  return out;
}
#else
struct EventLogReader::Impl {
  std::wstring problem = L"Windows only";
};
EventLogReader::EventLogReader(const wchar_t *, const wchar_t *, bool) : impl_(std::make_unique<Impl>()) {}
EventLogReader::~EventLogReader() = default;
bool EventLogReader::Available() const { return false; }
std::vector<std::wstring> EventLogReader::Poll(size_t) { return {}; }
#endif

std::wstring EventLogReader::Problem() const { return impl_->problem; }

std::wstring WheaProblem() {
  const EventLogReader probe(Channel(), WheaQuery(0).c_str(), false);
  return probe.Available() ? std::wstring() : probe.Problem();
}

void StartWheaMonitor() {
#ifdef PLATFORM_WINDOWS
  s_reader = std::make_unique<EventLogReader>(Channel(), WheaQuery(0).c_str(), false);
  g_App.Log(s_reader->Available() ? std::wstring(L"WHEA: watching the Windows log for hardware errors")
                                  : L"WHEA: not available (" + s_reader->Problem() + L")");
#endif
}

void PollWheaMonitor() {
  if (!s_reader) return;
  for (const std::wstring &xml : s_reader->Poll()) {
    WheaEvent e;
    if (!ParseWheaEvent(xml, e)) continue;
    NameWheaCpu(e);
    std::wstring line;
    {
      std::lock_guard<std::mutex> lk(s_mtx);
      line = s_log.Add(e);
    }
    if (!line.empty()) g_App.Log(line);
  }
}

void DrainWheaMonitor() {
  if (!s_reader) return;
  for (int batch = 0; batch < 16; ++batch)
    if (s_reader->Poll().size() < 64) break;
}

void StopWheaMonitor(bool pollFinal) {
  if (pollFinal) PollWheaMonitor(); // whatever arrived since the last look
  s_reader.reset();
}

void ResetWheaCounts() {
  std::lock_guard<std::mutex> lk(s_mtx);
  s_log = WheaLog();
}

uint64_t WheaCpuOrMemoryErrors() {
  std::lock_guard<std::mutex> lk(s_mtx);
  return s_log.CpuOrMemory();
}

std::wstring FormatWheaCounts() {
  std::lock_guard<std::mutex> lk(s_mtx);
  if (!s_log.Corrected() && !s_log.Uncorrected()) return {};
  return std::to_wstring(s_log.Corrected()) + L" corrected, " + std::to_wstring(s_log.Uncorrected()) +
         L" uncorrected";
}
