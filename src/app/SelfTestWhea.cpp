// SelfTestWhea.cpp - --self-test units for the Windows hardware error reports
// (WheaMonitor.h): event parsing, log limits and the event log subscription.
#include "core/WheaMonitor.h"
#include <ctime>
#include <string>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
std::wstring EventXml(int id, int level, const std::wstring &data) {
  return L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
         L"<Provider Name='Microsoft-Windows-WHEA-Logger'/><EventID>" +
         std::to_wstring(id) + L"</EventID><Version>0</Version><Level>" + std::to_wstring(level) +
         L"</Level><Computer>EXAMPLE-PC</Computer><Security UserID='S-1-5-19'/></System><EventData>" + data +
         L"</EventData></Event>";
}
} // namespace

void RunWheaSelfTests(SelfCheckFn check) {
  auto Check = [check](bool ok, const char *name, const std::string &detail = {}) {
    check(ok, name, detail);
  };
  WheaEvent cpu, pcie, memory, info;
  const bool parsed =
      ParseWheaEvent(EventXml(19, 3, L"<Data Name='ErrorSource'>1</Data><Data Name='ApicId'>0x6</Data>"
                                     L"<Data Name='MCABank'>27</Data><Data Name='MciStat'>0x982000000002080b</Data>"
                                     L"<Data Name='ErrorType'>10</Data><Data Name='RawData'>435045</Data>"),
                     cpu) &&
      ParseWheaEvent(EventXml(17, 3, L"<Data Name='Bus'>0x0</Data><Data Name='VendorID'>0x1022</Data>"
                                     L"<Data Name='CorrectableErrorStatus'>0x1000</Data>"
                                     L"<Data Name='PrimaryDeviceName'>PCI\\VEN_1022</Data>"),
                     pcie) &&
      ParseWheaEvent(EventXml(46, 2, L"<Data Name='PhysicalAddress'>0x1234</Data><Data Name='Bank'>3</Data>"), memory);
  Check(parsed && cpu.id == 19 && cpu.corrected && cpu.kind == WheaKind::Cpu &&
            cpu.detail == L"ApicId 0x6, MCABank 27, MciStat 0x982000000002080b, ErrorType 10" &&
            pcie.kind == WheaKind::Pcie && pcie.detail == L"Bus 0x0, VendorID 0x1022, CorrectableErrorStatus 0x1000" &&
            memory.kind == WheaKind::Memory && !memory.corrected && memory.detail == L"Bank 3",
        "whea: CPU, PCIe and memory events are told apart, only listed fields are kept", ToNarrow(cpu.detail));
  // Regression: uncorrectable PCIe events without CorrectableErrorStatus, memory
  // events without PhysicalAddress, and CPU events without MCABank fell through
  // to WheaKind::Other with empty detail.
  WheaEvent pcieUncorr, memNoAddr, cpuNoBank;
  const bool variants =
      ParseWheaEvent(EventXml(17, 2, L"<Data Name='Bus'>0x1</Data><Data Name='VendorID'>0x10de</Data>"
                                     L"<Data Name='UncorrectableErrorStatus'>0x4000</Data>"),
                     pcieUncorr) &&
      ParseWheaEvent(EventXml(47, 3, L"<Data Name='Node'>0</Data><Data Name='Module'>2</Data>"
                                     L"<Data Name='Bank'>5</Data>"),
                     memNoAddr) &&
      ParseWheaEvent(EventXml(18, 2, L"<Data Name='ApicId'>0x2</Data><Data Name='ErrorType'>1</Data>"), cpuNoBank);
  Check(variants && pcieUncorr.kind == WheaKind::Pcie && !pcieUncorr.corrected &&
            pcieUncorr.detail == L"Bus 0x1, VendorID 0x10de, UncorrectableErrorStatus 0x4000" &&
            memNoAddr.kind == WheaKind::Memory && memNoAddr.corrected &&
            memNoAddr.detail == L"Node 0, Module 2, Bank 5" &&
            cpuNoBank.kind == WheaKind::Cpu && !cpuNoBank.corrected &&
            cpuNoBank.detail == L"ApicId 0x2, ErrorType 1",
        "whea: uncorrectable PCIe, address-less memory and MCABank-less CPU events are classified",
        ToNarrow(pcieUncorr.detail + L" | " + memNoAddr.detail + L" | " + cpuNoBank.detail));
  WheaEvent decimal, leadZero, overflow;
  Check(cpu.apicId == 6 && cpuNoBank.apicId == 2 && pcie.apicId == -1 &&
            ParseWheaEvent(EventXml(19, 3, L"<Data Name='ApicId'>17</Data>"), decimal) && decimal.apicId == 17 &&
            ParseWheaEvent(EventXml(19, 3, L"<Data Name='ApicId'>010</Data>"), leadZero) && leadZero.apicId == 10 &&
            ParseWheaEvent(EventXml(19, 3, L"<Data Name='ApicId'>0x100000000</Data>"), overflow) && overflow.apicId == -1,
        "whea: the APIC ID of a CPU error is read as a number", std::to_string(cpu.apicId));
  Check(!ParseWheaEvent(EventXml(1, 4, L""), info) && !ParseWheaEvent(L"", info) &&
            !ParseWheaEvent(L"<Event><EventID>19", info) && !ParseWheaEvent(L"<EventID/><Level>3</Level>", info),
        "whea: informational and malformed events are ignored");
  WheaEvent odd;
  Check(ParseWheaEvent(EventXml(19, 3, L"<Data Name='MCABank'>1\n2 [x]" + std::wstring(200, L'9') + L"</Data>"), odd) &&
            odd.detail.size() == 48 && odd.detail.find_first_of(L"\n[") == std::wstring::npos,
        "whea: field text is bounded and stays on one line", ToNarrow(odd.detail));

  WheaLog log;
  int lines = 0;
  std::wstring first, last;
  for (int i = 0; i < 1000; ++i)
    if (const std::wstring l = log.Add(cpu); !l.empty()) {
      if (!lines++) first = l;
      last = l;
    }
  for (int i = 0; i < 100; ++i) { // many different errors
    WheaEvent e = memory;
    e.detail = std::to_wstring(i);
    lines += !log.Add(e).empty();
  }
  Check(lines == 4 + (int)WheaLog::kMaxDistinct && log.Corrected() == 1000 && log.Uncorrected() == 100 &&
            first.find(L"corrected CPU error (event 19, ApicId 0x6") != std::wstring::npos &&
            first.find(L"times") == std::wstring::npos && last.find(L"1000 times") != std::wstring::npos,
        "whea: every event is counted, repeats are logged at 1, 10, 100...", std::to_string(lines) + " lines");
  const uint64_t before = log.CpuOrMemory();
  log.Add(pcie);
  Check(before == 1100 && log.CpuOrMemory() == before,
        "whea: PCIe errors do not count for --stop-on-whea", std::to_string(before));
  Check(WheaQuery(0).find(L"TimeCreated") == std::wstring::npos &&
            WheaQuery(1800000000).find(L" and TimeCreated[@SystemTime>='2027-01-15T08:00:00.000Z']]]") != std::wstring::npos,
        "whea: reports since the start of an unfinished run are selected by time", ToNarrow(WheaQuery(1800000000)));
  // Regression: two earlier corrected warnings hid a later fatal uncorrected error.
  WheaEvent pcie2 = pcie;
  pcie2.detail = L"Bus 0x2, VendorID 0x10de";
  const std::wstring summary = FormatWheaSummary({pcie, pcie2, cpuNoBank});
  Check(summary.find(L"1 uncorrected and 2 corrected") != std::wstring::npos &&
            summary.find(L"uncorrected CPU error (event 18") != std::wstring::npos &&
            FormatWheaSummary({}).empty(),
        "whea: unfinished-run summary puts uncorrected errors ahead of corrected ones", ToNarrow(summary));
  // Regression: corrected errors differ in their address. After 32 of them a fatal
  // error was counted but not named, neither here nor in the log of a run.
  std::vector<WheaEvent> flood(40, cpu);
  for (size_t i = 0; i < flood.size(); ++i) flood[i].detail += L", MciAddr " + std::to_wstring(i);
  WheaLog live;
  for (const WheaEvent &e : flood) live.Add(e);
  flood.push_back(pcieUncorr);
  flood.push_back(cpuNoBank); // the last one caused the restart
  const std::wstring full = FormatWheaSummary(flood, false, true);
  Check(full.find(L"logged 2 uncorrected and at least 40 corrected hardware errors: uncorrected CPU error (event 18") !=
                std::wstring::npos &&
            full.find(L"; uncorrected PCIe error (event 17") != std::wstring::npos &&
            live.Add(cpuNoBank).find(L"uncorrected CPU error (event 18") != std::wstring::npos,
        "whea: a flood of different corrected errors does not hide a fatal one", ToNarrow(full));
  Check(WheaQuery(0, WheaLevels::Uncorrected).find(L"and (Level=1 or Level=2)]]") != std::wstring::npos &&
            WheaQuery(0, WheaLevels::Corrected).find(L"and (Level=3)]]") != std::wstring::npos,
        "whea: a past run's uncorrected errors are read on their own", ToNarrow(WheaQuery(0, WheaLevels::Uncorrected)));

#ifdef PLATFORM_WINDOWS
  // The real path from the subscription to the XML, with events every Windows
  // has (the WHEA provider normally has none).
  EventLogReader reader(L"System", L"*", true);
  if (reader.Available()) {
    const std::vector<std::wstring> events = reader.Poll(3), more = reader.Poll(3);
    Check(events.size() == 3 && !more.empty() && events[0].find(L"<EventID") != std::wstring::npos &&
              more[0] != events[0],
          "whea: the event log subscription delivers events in portions",
          std::to_string(events.size()) + " + " + std::to_string(more.size()));
  } else {
    Check(!reader.Problem().empty(), "whea: an unreadable event log is reported", ToNarrow(reader.Problem()));
  }
  for (const WheaLevels levels : {WheaLevels::Uncorrected, WheaLevels::Corrected})
    Check(!reader.Available() || EventLogReader(L"System", WheaQuery(1, levels).c_str(), true).Available(),
          "whea: Windows accepts the query for one kind of error");
  // Regression: --stop-on-whea ran without a word when the log cannot be read.
  const TestFault savedFault = g_RunOpts.testFault;
  g_RunOpts.testFault = TestFault::NoEventLog;
  const std::wstring problem = WheaProblem();
  g_RunOpts.testFault = savedFault;
  Check(!problem.empty() && WheaProblem().empty() == reader.Available(),
        "whea: a run can tell beforehand that hardware errors cannot be watched", ToNarrow(problem));
  // The query for a past run, on the real log: accepted, and its time limit works
  // (checked with all events; there are usually no hardware errors).
  EventLogReader past(L"System", WheaQuery(1).c_str(), true);
  std::wstring all = WheaQuery((uint64_t)time(nullptr) - 30 * 86400);
  all.replace(all.find(L"Provider"), all.find(L" and TimeCreated") + 5 - all.find(L"Provider"), L"");
  EventLogReader recent(L"System", all.c_str(), true);
  if (reader.Available()) {
    const std::vector<std::wstring> events = recent.Poll(1);
    const std::wstring limit = all.substr(all.find(L"'") + 1, 10);
    const size_t at = events.empty() ? std::wstring::npos : events[0].find(L"SystemTime='");
    Check(past.Available() && recent.Available() &&
              (events.empty() || (at != std::wstring::npos && events[0].substr(at + 12, 10) >= limit)),
          "whea: the log of a past run is read from its start on",
          ToNarrow(past.Problem() + L" " + recent.Problem() + L" " + limit + L" " +
                   (at == std::wstring::npos ? L"-" : events[0].substr(at + 12, 10))));
  }
  EventLogReader missing(L"ShaderStress-No-Such-Channel", L"*", false);
  Check(!missing.Available() && !missing.Problem().empty() && missing.Poll().empty(),
        "whea: a failed subscription only disables the monitor", ToNarrow(missing.Problem()));
#endif
}
