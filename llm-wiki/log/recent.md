# Recent Changes Log

## 2026-12-23 — Second review of today's commits, 11 findings fixed

- Trigger: user asked for a review of `ceaa355..f2436f3`, then for all fixes. Details: verification.md,
  docs/cli.md, CHANGELOG.
- Regressions of the same day: Ctrl+C in the second `--repro` run gave exit 5 (partial checksum
  compared); the error line limit counted bulk RAM errors and did not cover dispute verdicts;
  `--stop-on-error` could end before a dispute named the CPU.
- Gaps in new features: `--mode ram` with a small `--ram-mb` tested nothing (reproduced on the old
  build), `--stop-on-whea` without a readable log, fatal WHEA events hidden by a flood of corrected
  ones, `ShaderStress-second.log` emptied, GUI mode switch lost the storage note, leftover cleanup
  could delete the file in use after a folder change.
- The `--stop-on-error` race did not show in 4 runs of the old build; the unit tests of
  `UnsettledDisputes` / `ErrorStop` cover it, the smoke test only checks the result. The GUI paths
  are covered through `PrepareIoStream` and `RemoveLeftoverIoFiles`, not by clicks.
- Checked and fine: `EvtNext` with timeout 0 returns every match of a sparse query right after
  subscribing (compared with `EvtQuery` on a real System log).

## 2026-12-23 — Review follow-up of today's audit commits

- Trigger: code review of the 5 audit commits (`53390728..3d78f2d0`).
- Fixed:
  - `LpOfApicId` (`Topology.cpp`): explicitly query CPUID leaf `1` when leaf `0xB` returns `EBX == 0` (AMD Zen 1 / VMs with `max_leaf >= 0xB`), via pure `ApicIdFromCpuid`.
  - `KeepLogFile` (`RunJournal.cpp`): atomic `MoveFileExA(MOVEFILE_REPLACE_EXISTING)` on Windows / `rename` on POSIX instead of `remove` + `rename`, preserving `ShaderStress-previous.log` if the current log is locked or missing.
  - `ReportHardwareError` (`Verification.cpp`): use the atomic post-increment count returned by `AddHardwareErrors` instead of a racing second `.load()`.
  - `WheaMonitor.cpp`: `FormatWheaSummary` prioritizes uncorrected events ahead of corrected ones; `NameWheaCpu` inserts `= CPU ...` next to `ApicId` instead of at the end of `detail`; `ApicId` parsing uses explicit base 10/16 with `UINT32_MAX` range check.
  - `CliRun.cpp`: `DashboardIsaText` reports `Scalar (Realistic)` in `--mode compile` and omits ISA in non-compute isolated modes.
  - `SelfTestReference.cpp`: add `_M_ARM64` alongside `__aarch64__`.
  - `Scheduler.cpp`: shorten `StallChecks()` only for `Hang` and `EndlessJobChecks()` only for `Endless`; track cleaned I/O folders per directory instead of one process-wide flag.
  - `RelayCheck.cpp`: `NeedsRerun(e, core, mine)` skips redundant reruns for the first core of a dispute.
  - `cli_launcher.c`: explicitly match close/logoff/shutdown events in `ConsoleHandler`; `tests/run_tests.py`: unlink stale `ShaderStress-running.txt` in `_interrupt`; `SelfTestSystem.cpp`: clear `s_gaps` after coverage test.
- Added focused regression units in `SelfTestSystem.cpp`, `SelfTestWhea.cpp`, and `SelfTestPatterns.cpp`.

## 2026-12-23 — Audit of all stability tests, findings fixed

- Trigger: user asked for a full audit, then for all recommended improvements. Details:
  verification.md, overview.md (Platform.cpp), docs/cli.md, CHANGELOG.
- RAM handover: a RAM worker compared only its role, not its tester index. A model of the slot
  plan gave a wrong tester at the RAM phase start for 13 of 16 placements on 8C/16T and all 32 on
  16C/32T. `RunRamTesterSlice` now checks the index every step; the regression test parks a slice
  and moves its tester (fails without the check).
- Also: pair disputes, endless jobs, AVX-512/NEON references, timer opt-out, kept logs, coverage
  notes, Ctrl+C and console close, leftover storage files, staircase > 80 threads, `--mode
  ram|compile`, `--repro --cpu`, `--stop-on-whea`, WHEA history, error log limits, Linux memory size
  and CPU policy, committed hashes for the sensor files (`fetch_lhm_deps` copies from `lhm-deps/`).
- Checked by hand: closing the console leaves no unfinished-run record.
- Not done: the `StressConfig` parameters of the kernels are dead, but the pinned V3 sim takes
  them. Reacting to logoff/shutdown in a CLI run (needs a hidden window: user32 is loaded).
- Open: detection speed on a marginal setting; WHEA texts with a real event; a real AVX-512 or
  ARM64 CPU against the built-in values.

## 2026-12-18 — Storage-only run time starts after the test files are written

- Trigger: `test_smoke_storage_only` failed once right after a full build (0 bytes read in 2 s).
  Not only a test problem: writing the files counted as run time (details: verification.md).
- The test now checks the order and the length of the checked time from the log. The steady smoke
  runs with storage repeat once with 30 s if the drive was too busy to finish the file
  (`_smoke_mixed_io`): under three parallel writers it took up to 1.2 s of 3 s.
- Checked: 1 GiB file with `--duration 1`, and 2 s runs beside heavy writes.

## 2026-12-18 — Review of the detection upgrade: 13 findings checked

- Trigger: user-pasted review by another agent. Confirmed and fixed: handoff ring published before
  its assignment and frames that could stop, journal read without its lock, shared crash text and
  file handle, journal never refreshed in constant loads, POSIX crash of a second worker, stall
  state kept across GUI runs, extra sweep visit, `SetHandoffWork` with < 2 slots, hot-drop context
  during the all-core part, POPCNT, closing the window behind the crash message, wizard without
  `simd-mix`, stale texts. Details: verification.md, opt-audit.md.
- Not as claimed: on Windows a live journal could not be read by a second instance (the owner holds
  DELETE access, `ifstream` does not share it), so only two starts after a crash could race there;
  `set_terminate` is not needed on POSIX. The crash message stays without an owner window: owning it
  from another thread ties it to a GUI thread that may hang. Shutdown waits for it instead.
- Found on the way: crash text never reached a redirected stderr on Windows.
- Checked on Linux in WSL2: self-test, 10 double crashes, 5 x 8 simultaneous starts after a kill.
  With the wakeup removed the new ring test hangs. The POSIX double-crash loss was not reproduced
  (reports take microseconds); the closed-window path has no automated test (needs GUI clicks).

## 2026-12-17 — Detection upgrade (branch `detection-improvements`)

- Trigger: user asked whether Dynamic mode would catch systems that crash in UE5 games, then for
  all recommended improvements. Gaps found: little single-core time, silent crashes and hangs, no
  game-like load, no data crossing cores, only double-precision SIMD, goldens taken from the CPU
  under test.
- Added: run journal, crash explanation + exit 6, stall detector, error context, time to first
  error, `--stop-on-error`, `--phase`, built-in goldens, `simd-mix`, frame phase with verified
  handoff, longer sweep, fair core decks, mixed SIMD in Core Cycle. Details: verification.md,
  opt-audit.md (placement and load patterns), overview.md (modes).
- Replaced rule: the self-test demanded >= 55% heavy ISA over the first class of every phase; the
  light-load phases now run all classes, so it checks >= 60% of the all-core phases instead.
- Corrected: verification.md said `LIGHT_LOAD_MAX_COMPLEXITY` = 15000 (set by the review entry
  below); the code has 20000. The CLI help said 16 patterns while there were 15.
- Open: detection speed on a marginal setting (procedure in verification.md), package power of
  the new loads, a real freeze/reboot to confirm the notice.

## 2026-12-17 — Code review hardening (branch `fix/review-2026-12-17`)

- I/O batch refill (`IoStress.cpp`): `ReadStep` now defers writes until the last completion of a
  `Reap()` batch (`Issue(slot, k + 1 == n)`) so an early refill cannot overwrite a chunk whose
  earlier read in the same batch still needs an uncached mismatch re-read; asset fault injection
  always targets `[s.lead, s.lead + b.bytes)`. Added deterministic `TestIoBatchRefill` via
  `IoStreamer::ConfigureForTest`.
- Relay eviction (`RelayCheck.cpp`): `PutBack` evicts the oldest non-disputed entry of that
  workload type first so unsettled disputes survive long core visits (> 512 pairs).
- RAM pool & placement (`Scheduler.cpp`, `Patterns.cpp`): `ModeUsesRam()` skips `PrepareRamTesters`
  for isolated non-RAM modes (decompress, compile, storage); `kPhaseRandom` uses `NextRamPlan()`.
- WHEA & Watchdog (`WheaMonitor.cpp`, `Watchdog.cpp`): classify uncorrectable PCIe, address-less
  memory, and `MCABank`-less CPU events; drain idle WHEA events while stopped so finished GUI counts
  stay frozen; poll before `maxDuration` summary; reset `runAvgWatts`/`runPowerSamples` on
  `resetTimer`.
- Topology & build (`Topology.cpp`, `build.py`): zero-size guard on Windows cache walk, level-3 +
  `K`/`M`/`G` sysfs parser (`ParseCacheSizeBytes`) for Linux L3, `finally` cleanup for `obj_dir`.
- Fixed stale `verification.md` numbers (`1024 entries` / `20000` -> `512` per workload / `15000`).

## 2026-12-17 — Test runner: `--only`, timings; waiting rule

- A 2-minute suite cost 7 minutes because the agent polled the output for a text the runner never
  prints. Rule and reference times in AGENTS.md; the runner now prints total time and the slowest
  tests (127 s in total, 59 s of it the two sanitizer builds and their runs).
- `_smoke` forced `--isa scalar-sim` even when a test passed its own `--isa`; fixed.

## 2026-12-17 — Detection coverage: Core Cycle, RAM phase, hot drop, WHEA

- Trigger: user-pasted review by another agent, checked against the code; user chose items 1-5.
- Core Cycle Auto rotation (`CoreCycleWindowFor`), RAM phase + tester pool + moving placement
  (`RamTesterAt`, `PrepareRamTesters`), hot drop phase, light ISA in every light-load phase, job
  size limit at 1-2 threads, `RandomVerify` classification, WHEA monitor (`WheaMonitor`). Details:
  overview.md (modes), verification.md (mechanisms), opt-audit.md (placement and load patterns).
- `RelayTable::kCapacity` now counts per workload type (512), because one visit runs several.
- Found on the way: a mode switch during a run kept RAM testers sized for the old mode.
- Validation (5700X, 10 threads, 4 GiB RAM, one 124 s dynamic loop): 0 errors, 8753 pairs,
  52 unpaired, hot drop 72 aborted of ~1150 jobs (cut at the drop, by design).
- Open: time to detection on a known marginal setting (nothing here is measured against one);
  package power of the new phases; no real WHEA event seen yet. Steady mode's testers were
  spread afterwards (user decision; fixed placement, no rotation, to keep the load constant).

## 2026-12-17 — Commit author changed to aufkrawall, new commit IDs

- The 160 commits of the local 3.6.0 line were rewritten (author and committer only; files,
  dates, messages unchanged). Commits up to 3.5.4 and all tags kept their IDs.
- IDs in docs and comments were updated. Local power snapshots (`SNAPSHOT.json` GitHead) and
  old commit messages still name the old IDs: look them up in the git-ignored
  `audit/commit-id-map-2026-12-17.txt` (old, new). The old history is in
  `audit/history-before-author-rewrite-2026-12-17.bundle`.

## 2026-12-17 — No build path in Windows programs

- LLVM: `-Wl,--Xlink=-pdbaltpath:ShaderStress.pdb`; MSVC: `/pdbaltpath:`. Zig never stored a
  path. `test_no_local_paths_in_programs` scans every default target; it failed on the old
  LLVM and MSVC programs. Instructions unchanged (MSVC: addresses shifted by 64 bytes).
- Symbol lookup now needs `-y <exe folder>`, see debug-tools.md.
- Only unreleased 3.6.0 builds were affected (PDB output dates from 2026-10-03; 3.5.4 x64
  Windows archives scanned: clean), so there is no changelog entry.

## 2026-12-17 — build.py compiles files in parallel

- `scripts/compile_pool.py`, used by `build_windows_target`, `build_kernels.py`, `build_msvc.py`;
  timings and the identical-code check are in overview.md. Tests: `test_parallel_compile`.

## 2026-12-17 — Decompression: fixed 16-byte copies

- `CopyWide` in `Decompress.cpp`; see opt-audit.md and ledger P081. Decode +19% (Zig v3),
  +42% (LLVM v3). Tests: `TestLzhCopies` (hand-built blocks, every run length 0-49 per offset
  class, blocks ending in a match, guard bytes behind the slack). Speed itself has no test
  (no timing assumptions in tests).
- Open: package power (user reading before: 110-115 W, 16 threads). Next candidate if it is
  still too low: a vectorized step after decoding (byte-shuffle / delta filters); not
  floating-point filler.

## 2026-12-17 — Storage-only test unpacks compressed blocks

- `IoAssets.h/.cpp`, `--mode storage`; pattern/path helpers moved to `IoFile.cpp` (pure
  move, `IoStress.cpp` had reached the 800-line limit).
- Open: package power of the new load (user reading before the change: 42 W); whether the
  mixed-mode stream worker should use compressed blocks too.

## 2026-12-17 — Storage reads ran one at a time; first package power readings

- Found through the user's storage-only run (16 workers 2.5 GiB/s vs one worker 0.85):
  see "Serialized reads" in opt-audit.md. Fixed by creating the file uncached.
- User readings (GUI, 16 threads, 5700X, external sensor tool, 5-15 s runs, not the A/B
  protocol): decompression 112 W, RAM only 80 W, storage only 42 W.
  Decompression is at the level of the realistic compiler sim (~110 W). RAM only is limited
  by memory bandwidth (one tester verifies at 23 GiB/s, 16 at ~4 GiB/s each).

## 2026-12-17 — Power summaries per run and dynamic phase; open measurements

- Checked with a stand-in `PowerReader.exe` (fixed readings); not yet with the real sensor
  (needs an elevated run).
- Open, needs measured watts first: 8-stream Huffman / rANS, match prefetch, RAM pattern
  families (memory controllers scramble data, so fixed patterns may not reach the bus as
  written). SIMD copies and storage reads into the decoder were done the same day.

## 2026-12-17 — Decompression: fixed corpus in all modes, stepwise rebuild

- `DecompDatasetSeed` + per-worker dataset counter; `Build` is interruptible and services I/O.
- Corpus seeds after the first differ from earlier builds; replay with the logged corpus seed.

## 2026-12-17 — Cross-core repeats in single-core phases

- `RelayCheck.h/.cpp`: see verification.md. Golden cadence now uses `Worker::streamJobs`, so
  repeats (which count in `localShaders`) do not shift it.

## 2026-12-17 — Dynamic single-core phases: ISA rotation, decompression

- Sweep ISA aliasing fixed (`SweepIsaClass`); decompression added to phases 8-10.
- Open: whether this finds marginal cores faster is unmeasured (needs known-bad settings).

## 2026-12-17 — RAM verify speed, cache-evicting retry, L3-sized verify gap

- Regression found while reviewing an external audit: `d2b4f45` halved `VerifyPattern`
  (26 -> 11-12 GiB/s per core, v3 builds). Fixed with a branch-free difference array;
  `ClassifyMismatch` now serves verify, complement, burst and inversion.
- No automated test guards the speed (timing assumptions are not allowed in tests); check
  the `verify ... GiB/s` field of the RAM tester pass line after touching the loop.

## 2026-12-17 — Agent instructions re-synced with upstream templates

- `AGENTS.md` now carries upstream `llm-prompt-templates` `dacc2f3`, `164ca91`,
  `5e03553`, `f302fab`: sandbox/auto-approval handling (adapt the execution,
  never skip tests), `## Shell and platform` (shell identification, no
  PowerShell 5.1 fallback, no large content on a command line), deep-module
  design guidance exempting the per-ISA kernel backends, and headless /
  non-disruptive test runs.
- Verified everything else is in sync: `tools/discover-debug-tools.ps1` and both
  security installers are byte-identical to upstream; the three PowerShell test
  scripts differ only in their default path parameter; the `llm-wiki/` pages
  carry only project additions; `tool-paths.example.env` is ahead (scanner
  overrides).
- Deliberately not vendored (upstream installs them only on explicit request):
  `audit-template-v3-polyglot.md` + `audit-language-profiles-addendum.md` and
  `security-audit-template.md` + `security-audit-sast-addendum.md`. An audit
  therefore still needs the prompt from upstream.

## 2026-11-21 — Decompression copies and RAM inversion

- LZ uses 16-byte copies for eligible long matches and a repeated-byte fill
  for offset 1. Tests cover both sides of the 8- and 16-byte overlap boundaries.
- Random RAM inversion prefetches four lines ahead in the existing
  permutation. The verify-and-invert order and mismatch reporting are stable
  across interrupted slices. Throughput and power effects are unmeasured.

## 2026-11-21 — Isolated GUI workloads

- The GUI starts the selected number of workers. The workload selector can
  use the existing mode buttons or choose decompression, shader compilation,
  storage, or RAM alone. Controls apply before Start.
- Isolated I/O workers own separate scratch files and queues. They split the
  configured file size and the aggregate rewrite budget. Windows uses
  delete-on-close for cleanup after crashes. Isolated RAM workers split a
  memory budget captured before allocation. Setup failures report incomplete
  coverage and park the affected worker.
- Storage verification checks each word against its offset and generation.
  The unused serial hash has been removed. Power effect remains unmeasured.

## 2026-11-20 — Decode-only diagnostics

- `--mode decompress` selects every worker or one physical core with
  `--decomp-core`. The first corpus can be repeated with the logged
  `--decomp-seed`. Default duration is 15 s.
- The fixed corpus output is compared with the embedded reference digest.
  The run records worker time spent on generation, staging, decode and
  verification. The watchdog reports average package power when the
  Windows sensor supplies samples after warm-up.
- `--io-depth 1–64` permits bounded comparisons of storage concurrency.
  Existing settings still select a queue depth of 16.

## 2026-11-20 — RAM and storage fault evidence

- RAM verification retains first-read differences by word within a block.
  A retry at a different word can no longer mask the original offset.
  Ascending passes begin checking the first written regions after a 32 MiB
  gap and finish the tail in the normal verify phase.
- The storage tester checks the whole file in order on one lane alongside
  the random reads. It charges attempted rewrites to the byte budget and
  queues readback of each completed rewrite in a separate buffer. Native
  transfer errors, repeatable corruption and changed corruption on retry
  have distinct evidence. Targeted regression cases live in `SelfTestAux.cpp`.

## 2026-11-15 — Improvement plan batch 4: I/O streamer rework (E1-E4)

- `IoStress.cpp` rewritten around `IoBackend` (`IoBackendWin.cpp`, `IoBackendPosix.cpp`):
  QD16, mixed read sizes, queried sector size, budgeted generation-tagged
  rewrites, transient/stale/persistent classification by uncached re-read,
  `--io-path` / `--io-readonly`, GUI folder field. Self-tests inject lost and
  corrupted writes and corrupted reads. E5 (Linux io_submit, macOS AIO) is
  compile-only: unverified at runtime.
- Open: B3 corpus revision (workload revision 2), B4 (needs counter tool +
  reference workload from the user), B5 docs.

## 2026-11-15 — Improvement plan batch 3: RAM write stress, LZH decompression

- C2/C3 (commit b3d616a): RAM write-side phases (random-order invert,
  complement verify, x64 NT burst), odd passes descending streaming fill and
  random-first, tester slots 2/3/4, no 16 GiB cap in steady, VirtualLock.
- D1-D4: `Huffman.cpp` (canonical, 11-bit, 4 streams), LZH chunk codec with
  24-bit offsets (`Decompress.cpp`), `DecompressData.cpp` (text / records /
  floats / noise + far repeats), `DecompressJob.cpp` (regenerate every 4
  jobs, alignment rotation, attribution). Old LZ4-style codec removed.
  Pinned digest for seed 0x5EED in `SelfTestDecomp.cpp`. First Huffman
  refill (byte-wise, per symbol) made a pass ~2 ms and cut smoke I/O to
  ~1 GiB; 8-byte refill + 5 symbols per round: ~0.35 ms, I/O 5.0-5.9 GiB
  (old build 5.9-6.9 GiB in the same 3 s smoke).
- Power: ledger P076, not measured (not in the power-window mix).

## 2026-11-15 — Improvement plan batch 2: constant benchmark jobs, workload revision, sim golden job

- A1: `BENCH_JOB_COMPLEXITY` 14000 for every benchmark job; arithmetic model
  (16 threads, 180 s, cost ~ complexity, 12 seeds): old mix ~1% spread,
  constant 0 (`TestConstantJobs`).
- A4: scalar-sim golden input (seed 68, complexity 20000; found by a search
  over seeds 1..400: all 6 classes + spills; complexity 14000 cannot hold all
  classes, their sizes sum to 32256 values = 18432 units); `classMask` diag;
  `GoldenInterval(mode, workers, type)` (sim x4, benchmark x8 = 512).
- A3: `kBenchWorkloadRev` 1, `kProofFormat` 2, `proof.workloadRev`, Python
  reference updated; fingerprint `0xf20d6cca4eb766c9` pinned for rev 1.
- V5 self-tests moved to `SelfTestV5.cpp` (pure move).
- Power: ledger P075, not measured.

## 2026-11-15 — Improvement plan batch 1: RAM transient errors, exact benchmark window, V5 diag/alloc

- Trigger: user-pasted improvement plan (audit follow-up, items A-E); batch 1
  = defects without a contract change (C1, A2, B1, B2).
- C1: `VerifyPattern` verifies per 4 KiB block; a clean re-read now yields a
  transient error instead of 0 (`TestTransientRead`, scan/re-scan buffers).
- A2: `JobStream` (Verification) + `BenchRecorder` (BenchProof) with a
  steady-clock deadline and window generation; minute rates from finish-time
  buckets, rounded. Fake-clock tests in `SelfTestBench.cpp`. GUI ISA change
  in a running benchmark restarts it. Details: online-leaderboard.md.
- B1: `RecordLiveInStats` (diag) fills `liveInSum` / `livePeak` /
  `liveBlocks` once per compile (allocation-input liveness).
- B2: `Mach::cursor` replaces a per-shader `std::vector` (ledger P074, power
  unmeasured); invariant test rejects local vectors in V5 hot files
  (`// cold:` marks diag/self-test lines).
- Open: transient attribution reads from cache, not DRAM (no clflush re-read).

## 2026-10-14 — Realistic V5: real register spilling (M7, P073)

- Trigger: external realism audit (pasted by the user) found that a full
  register file only marked temporaries spilled and encoded s0 / v0; user
  asked to implement real spill/reload insertion.
- Done: allocation rounds with spill weights (`..Ra.cpp`), spill rewrite /
  slots / patching / slot-dataflow validator / unit test
  (`..Spill.cpp`), new machine ops `v_readlane_b32`, `v_writelane_b32`,
  `p_start_linear_vgpr`, scratch dwords in the program header, `spill=`
  stats + `--perf-stats` line, corpus golden `0x043733173e3ac8ef`.
  Details: [opt-audit.md](../opt-audit.md) M7, ledger P073.
- Corpus: 524 spilled temps (492 SGPR), 2297 reloads, 0 validator errors;
  `--perf-stats` +7-9% cycles/complexity. The (42, 1000) golden is unchanged
  because that job compiles no spilling shader, but benchmark jobs with
  large shaders change: Scalar (Realistic) scores and job results differ
  from earlier builds (`simModel` stays `v5`; no leaderboard results exist yet).
- Open: power not measured; ARM64 bit-exactness of the new corpus golden
  unverified (x64 Zig/LLVM/MSVC identical); possible pre-existing phi-copy /
  terminator-range register overlap (opt-audit M7, unverified).

## 2026-10-13 — Online leaderboard Phase 1: verifiable benchmark results

- User goal: free, account-less online leaderboard for scalar-sim (V5) with
  score, power, efficiency, unique names, 3DMark-like tamper resistance.
  Decisions: Cloudflare Worker relay (owner account only), GitHub repo + Actions
  + Pages as database/site, only scalar-sim eligible, nothing secret in the
  client. Design + threat model: [online-leaderboard.md](../online-leaderboard.md).
- Done: SHA-256 + Merkle work proof (`WorkProof.*`), benchmark recorder/cut,
  average power, result file, `--challenge`, `--bench-window`, Python reference
  checker, tests. Online score = all finished jobs / 180 s (provable), GUI score
  unchanged.
- `--verify-result` recomputes sampled jobs (2-thread verify of a 2 s window:
  ~168 jobs, a few seconds); forged self-consistent files are rejected.
- User: names are user-chosen display names, never the system account name.
- SS4 hash (score + power + flags); hash code moved from Common.cpp to
  `src/core/BenchHash.cpp`.
- Open: user key pair (Phase 2), ARM64 bit-exactness, Phase 2 server pieces.

## 2026-10-13 — Upstream prompt-templates parity: security installer, discovery docs, tool-paths overrides

- Merged security audit and secret scanner path overrides (`GITLEAKS_PATH`, `TRUFFLEHOG_PATH`, `CHECKSEC_PATH`, `SEMGREP_PATH`, `OSV_SCANNER_PATH`, `FLAWFINDER_PATH`) into root `tool-paths.example.env`.
- Added `tools/README.md` documenting non-mutating Windows debug-tool discovery (`tools/discover-debug-tools.ps1`), output artifacts (`debug-tool-manifest.json`), and architecture resolution.
- Imported portable security audit and secret tool installer helpers (`tools/install-security-audit-tools.ps1` and `tools/install-security-audit-tools.sh`) from upstream `security-audit-template/` for optional user-space installation of portable tools (`gitleaks`, `checksec`, `semgrep`, `osv-scanner`).
- Added automated regression tests `tests/test-installer-wizard.ps1` and `tests/test-generic-debug-discovery-integration.ps1` and integrated them into `tests/run_tests.py` (total 173 lightweight tests passing).
- Documented installer commands in `tools/README.md` and updated `CHANGELOG.md` under Unreleased.

## 2026-10-08 — Review fixes: lost RAM/pair errors, job admission, ISA override, power verdicts

- External review of 45 commits (09-24..10-08) raised 7 findings; all confirmed
  in code and fixed, each with a self-test that fails before the fix (checked
  with a build that reverted the fixes: 7 FAIL; pair-table / ISA-override
  tests fail by construction of the old code).
- RAM (`d33cce2`): errors were reported only in `FinishPass`;
  `ReleaseRamTesters` reset them. Now `ReportNew` after each step;
  `RunRamTesterSlice(..., maxSteps)` + `RamTesterCorruptForTest` drive a real
  16 MiB tester in `--self-test`.
- Pairs (`ce0339b`): `pairId % 1024` slots -> ordered map of pending results
  (`kMaxPending` 65536, oldest evicted + counted), `JobSpec::run` for
  stragglers, `PairTable::Cancel` on aborted jobs, outcome `Unpaired`;
  `Health:` shows `pending` / `evicted`.
- Admission (`ce0339b`/`a24c5ad`): `WaitForRole(..., &gen)` + `AdmitWork`;
  `BeginJob` -> `JobAdmitted` revalidates (park/stop) instead of
  re-snapshotting. `RunComputeJob` checks before taking a job from the stream.
  Pause test sequences on `PatternParkCount` with a yield loop (no sleeps).
- ISA (`a24c5ad`): `g_App.patternWorkload` -> `patternIsaClass`, resolved per
  job by `PatternWorkloadNow` against the live selection.
- V5 unroll (`ccf915b`): exit phis skipped; V5 golden unchanged (golden input
  does not hit the case). `RunRealisticCompilerSimV5LoopTest` hand-builds the
  loop and evaluates the unrolled values (101 before, 106 after).
- Power tool (`085055d`/`96d052e`): `declared_baseline` before shuffling,
  `Baseline` in rows + `session.json`; `verdict(..., pairs)` needs 5 pairs,
  no 1 W floor (user rule: no fixed watt tolerance). Tests use 5 pairs; new
  mocked `run_session` test.
- Open: ARM64 / AVX-512 / Unix runtime of these paths unverified (Windows x64
  only); whether any shipped V5 corpus shader has an exit phi fed by an
  unrolled loop is unmeasured.

## 2026-10-08 — Upstream prompt-template synchronization & discovery tests

- Synchronized `AGENTS.md` with upstream `llm-prompt-templates` (commits `fdc6a2b`,
  `1bbdd1c`, `bfafdd5`, `338ae94`).
- Added `## Test apps and computer use` section: preference for scripted/CLI/harness
  verification over interactive computer use, bounded test durations, complete
  process lifecycle management (confirming no child processes linger), and gated
  interdependent app startups.
- Refined debug logging guidance to require economical consumption (token/human-efficient,
  single-line entries, rate-limiting, and truncation/capping).
- Added rule to split non-trivial tasks into small, self-contained reviewable commits.
- Added deeper change verification principles and strict tool substitution rules.
- Added automated unit test `tests/test-debug-tool-discovery.ps1` for
  `tools/discover-debug-tools.ps1` and wired it into `tests/run_tests.py` under
  `LIGHTWEIGHT_TESTS`.

## 2026-10-08 — Dynamic mode redesign (detection per time)

- User: make dynamic optimal, short runs. Gaps found: one ISA for all
  phases (Auto = AVX2), jobs aborted at every load step (unverified), no
  load steps faster than 50 ms (PatternSleep 10 ms / timer 15.6 ms), golden
  checks every 128 jobs even with 1 thread, phases not attributable.
- Done: `src/engine/Patterns.cpp` (14 x 8 s, seed logged, per-phase
  summary), `WorkAssignment::paused` + `PauseWork` (jobs park in
  `StopRequested` via `WaitForAssignmentChange`), `SetPulse` (TSC epoch,
  pause-spin off-windows, `PulseGate`), `g_App.patternWorkload` +
  `ActiveComputeWorkload`, `GoldenInterval(mode, comps)`,
  `CountComputeAborted`. SetWork clears pulse/pause; StartModeWork resets
  the ISA override (benchmark untouched).
- Validation run (5700X, `--threads 10`, 118 s, 512 MiB RAM/I/O): 0
  aborted in phases 3/4/7/14, parks 280 (load steps) / 798 (square wave);
  pulse phase ~68% of full-load throughput at ~53% duty; 0 errors.
- Tests: self-test pause/resume, pause+role change, pulse off-window exit,
  pulse arithmetic, SetPulse ticks, phase ISA plan, golden intervals
  (futures, no timing); invariant `test_invariant_dynamic_patterns`.
- User priority: the hardest (synthetic AVX2/AVX-512) load gets the
  biggest share -> `DynamicPhaseIsaClass` (heavy ~64%, sim ~24%, light
  ~12%; light-load phases rotate per loop, sim first, because heavy loads
  lower boost clocks there). Self-test asserts the ordering.
- Open: time-to-detection vs OCCT / y-cruncher / CoreCycler on a
  deliberately unstable setting; sim stop-check granularity (per shader
  function) limits sub-ms pulse edges for the sim ISA (pulse phases use
  synthetic kernels with Auto).

## 2026-10-08 — RAM/I/O testers on pinned worker slots, async I/O, 16 RAM chains

- User goal: e.g. 12 compiler + 2 decompress + 1 RAM + 1 I/O threads keep a
  16-thread CPU at a constant 100% without extra threads (context switches).
- Measured before (5700X, steady `--threads 6`, during heavy foreign load,
  so only the structure was used): I/O thread ~22% CPU (8% kernel), QD1
  synchronous reads. RAM random phase: 1 dependent chain (12 M reads/s).
- Done: `WorkerRole::Stream` / `WorkerRole::Ram` slots (`PlanWork`), aux
  threads and `s_auxCv` removed; `IoStreamer` (overlapped QD 8 on Windows,
  creation interleaved), `RunDecompressJob` per-pass hook; RAM resumable
  slices, `RandomVerify` 16 chains (micro-benchmark in opt-audit), steps
  `words/32`. Fallbacks: unavailable RAM tester or `--no-decompress` with a
  disabled streamer run compute jobs; `--no-decompress` stream slot blocks
  on its own reads (no filler).
- Measured after (no foreign load): all 6 threads 96-100%, I/O 47.7 vs
  11.4 GiB verified per run. Power: unmeasured.
- Tests: self-test slot planner + sweep, chain read counts, I/O pattern,
  real 1 MiB overlapped streamer round trip; smoke `steady --no-io` (RAM
  slot). Open: Linux io_uring/AIO (cross-compiled only); steady mix and
  `RamThreadCountFor` (2 on 8+ LPs) left unchanged pending user decision.

## 2026-10-07 — Jumpy jobs/s display fixed (RateMeter)

- User report (cosmetic): rate very jumpy during the benchmark. Root
  cause: 1 s completion windows over a heavy-tailed job mix
  (`ComplexityForPair`: 1/16 up to +100k, 1/256 up to +400k). Fix:
  `src/engine/RateMeter.h` sliding window (benchmark 10 s, else 2 s);
  simulation of the job mix: ±6.4% -> ±2.2% (sd). Also fixed the CLI
  "Avg Rate", which printed the last 1 s window. Self-test `rate meter:*`
  (bursty input that the old 1 s window would fail).

## 2026-10-07 — V5 M6: code replicas for a real compiler's code footprint (P072, unmeasured)

- User: benchmark validity across CPUs matters most; asked for a compact
  fix of the code-footprint gap (V5 235 KiB vs real compilers' MBs).
- Done: templated replicas of the hot workers (opt-audit M6), golden
  unchanged, V5 code 722 KiB, single-thread +7-9%. User reading ~110 W
  (unchanged, kept). Code side considered complete by the review. First attempt (flatten
  per-block lambdas) gave almost no footprint; replaced.
- Open (from the benchmark-validity review): correlate V5 scores with real
  compile times on other CPUs (incl. ARM); ARM64 bit identity untested on
  hardware; threads share nothing (scaling may be optimistic).

## 2026-10-07 — V5 M5: ACO instruction buffer, register demand, load scheduler (P071, unmeasured)

- User asked for "one big change" covering realism and power, then tests
  `bin/x64-zig-v3` manually. Chosen: instruction pool (monotonic buffer),
  register demand + occupancy, SMEM/VMEM scheduler (opt-audit M5). Not
  chosen: known-bits (already in Fold.cpp), multi-stage VS+PS pipelines
  (large generator change; adds compiles, not power per unit of work),
  interference-graph RA (ACO itself uses SSA linear assignment).
- Bug found while testing: ACO-style window sizes go to 0 at 10 waves
  (350 - 35w); clamped w to 4..8 (unit test caught it: no SMEM moved).
- Tests: 201/201 (`--stress --sanitize`), self-test 94/94 on Zig/LLVM/MSVC
  x64 and v3. User's manual reading: ~110 W, not regressed (P071, kept).

## 2026-10-07 — V5 is the default scalar-sim; V3 comparison build `x64-zig-v3-simv3`

- Handoff step 1 reported (M2–M4 trend; note: M4's 110.0 W equals P065's
  V3 110.0 W from a separate session). Step 2 done: dispatch/labels flipped
  (`SHADERSTRESS_REALISTIC_V3` replaces `SHADERSTRESS_REALISTIC_V5`;
  `Common.h`, `Common.cpp`, `SynthKernels.cpp`), build variant `-simv3`,
  run_tests flag checks, new self-test `scalar-sim dispatches to the
  configured realistic sim` (passes on Zig/LLVM/MSVC and the simv3 build).
  Old `bin/x64-zig-v3-simv5` output dirs are stale leftovers (git-ignored).
- Step 3 done (P070): Zig 108.9 W / LLVM 108.0 W / MSVC 108.5 W, all
  within noise (CI ±1.3–3.1 W); jobs/s 479 / 466 / 436. Recommendation:
  Zig. All three handoff steps complete; open: power/realism trade-off
  (recovery ideas in power-ledger P069), user decides.

## 2026-10-07 — V5 realism M2–M4 (machine back end, loops/CF, memory): 110.0 W (P069)

- User: implement remaining milestones (ISel/waitcnt/encoders, loops +
  CF restructuring, allocator/hash maps/strings), measure each vs P066, make
  V5 default with a V3 comparison build, then the compiler session.
- M2 done: GFX9-like ISel / RA / copies / s_waitcnt / encoders replace IR
  liveness+RA+emit. P067 **111.5 W vs P066 114.3 W (−2.8 ±1.0)**, jobs/s 665.
- Bugs found: (1) `const MTemp &` held across `NewTemp()` (vector growth) →
  benchmark crash 0xC0000005 in large shaders, not in the small self-test
  shaders; ASan + fresh-thread regression test. (2) MSVC evaluates call
  arguments right to left: two code-emitting operand helpers in one call made
  the checksum compiler-dependent; sequenced, rule documented in Isel.cpp.
  (3) A test thread without `SetFpuFlushMode()` folded denormals differently
  (not a product bug: workers set FTZ/DAZ).
- M3 done (P068 **111.9 W**, −2.6 ±0.3 vs P066): loops (LICM/unroll),
  exec-mask lowering, machine optimizer. Bug found: positional operand slots
  (v_cndmask mask invisible to liveness in the P067 build).
- M4 done (P069 **110.0 W**, −4.7 ±0.7 vs P066; jobs/s 489 vs M3 605):
  thread heap, heap-allocated machine instructions, StringMap/DenseMap,
  value numbering, SHA-1 keys, per-thread pipeline-cache index.
- PAUSED here at the user's request (compact). Resume with, in order:
  1. Report M2–M4 power to the user (114.3 -> 111.5 -> 111.9 -> 110.0 W);
     optional recovery ideas in power-ledger P069 (user decides).
  2. Flip V5 to the default scalar-sim in all builds, add a `-simv3`
     comparison variant (build.py variant like `-simv5`), rename UI strings,
     update run_tests simv5 checks, AGENTS.md V3-pin text, wiki/changelog.
  3. Compiler session on V5: zig-v3 vs llvm-v3 vs msvc-v3 (baseline + 2,
     5 runs), then the recommendation.

## 2026-10-07 — V5 realism milestone 1 committed: 114.3 W (P066)

User decisions (2026-10-07): **V5 becomes the default scalar-sim and will
ship**; realism upgrade wanted ("ideally without lowering power"; ~115 W is
fine, maybe less — user decides later); recommend a compiler after measuring
V5 on zig-v3 vs llvm-v3 vs msvc-v3 (one session, not yet run).

- Milestone 1 (real DXIL op table, typed 4096-shader pixel/compute corpus,
  exact folding, real lowering passes, list-based back end): P066 **114.3 W
  vs P065 117.1 W (−2.8 ±0.5 W)**, jobs/s 1417 vs 1807. Golden
  `0x3b44fe5e0fa74778` identical on Zig/LLVM/MSVC.
- Root causes fixed: (1) `RunDce` erased unused constants → freed slots
  still referenced by the constant DenseMap → `GetConst` and `NewNode`
  handed out the same slot (validator: use-count mismatch after
  `VectorizeLoads`, list break after scheduling). Constants are now never
  erased; `ValidateIr` checks every map entry. (2) Generator dropped values
  (pending overflow, if-arm results, i32/i1 leftovers): 78% dead. Now open
  trees join (`MakeRoom`/`Combine`, `Reduce` per scope; phis need room made
  *before* the opening branch — a combine between phis broke back-edge
  patching, ASan heap overflow in `Encode`). (3) Branch conditions derived
  from constant-only chains folded ~half of all branches (dead CF 86% of
  dead nodes); `cd_` tracking + `PickVar` keep conditions variable, only
  pipeline-state bits fold. Dead now 6.7% (diag) / 15.9% (`--perf-stats`).
- New regression coverage: corpus self-test requires < 0.1% unused generated
  values (`ShaderRef::unused`), validator const-map check; `[INFO]` stats
  lines in `--self-test`.
- Process lesson: run CLI modes via `ShaderStress.com` only (an `.exe`
  self-test popped a GUI dialog on the user's desktop; AGENTS.md rule).
  `SHADERSTRESS_EXTRA_DEFINES` builds land in `bin/<target>-tuning`.

Next steps, in order:
1. Remaining milestones: M2 ISel to GCN-like machine instrs + waitcnt +
   format encoders; M3 loop analysis/LICM/unroll, structurizer / exec-mask
   lowering, peephole select; M4 per-thread size-class allocator, DenseMaps,
   strings (no locked shared caches: verification gap + timing-dependent).
   Measure each milestone against `P066-realism1` (baseline + 2, 5 runs).
2. Flip V5 to default: all builds run V5 for scalar-sim, add `-simv3`
   comparison variant, rename UI strings, update run_tests simv5 checks,
   AGENTS.md V3-pin text, wiki/changelog; then compiler comparison session.
Pitfalls: bash heredocs turn `\n` in Python/C strings into real newlines
(use the Edit tool or chr(10)); never pass several `Pick()` calls as
arguments of one call (unspecified evaluation order → compiler-dependent
corpus); anything that pushes generator values (e.g. `PickCond`) must run
before `MakeRoom` for a phi group.


## 2026-10-07 — Realistic V5 shader-compiler model: 118.0 W (P060–P065)

- User request: a workload that is both realistic DXBC/DXIL compile load and
  high power. V4 test model replaced by V5 (`WorkloadRealisticV5*.cpp`,
  `x64-zig-v3-simv5`); V3 stays pinned/default. P065: **V5 118.0 W vs V3
  110.0 W** (+7.9 ±0.9 W) on the 5700X; details in power-ledger P060–P065.
- Levers: 128-byte LLVM-style IR nodes (+4.5 W, P063) and a 48-pass
  NIR-style lowering pipeline (+5.0 W, P064); more passes saturate.
- Bugs found and fixed on the way: stale `liveOut` of deleted blocks made
  results depend on earlier arena contents (cross-core mismatch, exit 5);
  the new IR validator found combine's constant-right operand swap not moving
  uses, folded constants left in instruction lists and stale list heads.
  Regression coverage: V5 self-tests (thread-history independence, IR
  validation in diagnostic and all-shader runs, statistics bounds, golden
  `0x880cc0edc3288ba2`).
- Measurement procedure (user, 2026-10-07): 5 paired runs per binary, CI
  verdict, at most baseline + 2 candidates per session (<= 345 s, enforced);
  foreign CPU > 10% per window auto-repeated (job-object accounting).
- Open: user decision whether V5 replaces V3 (score continuity, V3 pin).

## 2026-10-06 — Realistic V4 test build (P059)

- User context: real driver shader compiles on all 16 threads of the 5700X
  draw 108–115 W, so V3's ~108–112 W already matches real-world power; V3's
  microarchitectural shape differs (see opt-audit "Other workloads").
- New `src/workloads/WorkloadRealisticV4.cpp` (compiled into every build,
  self-tested: determinism, seed/complexity sensitivity, golden
  `0x79d79ad453b38391` identical on Zig/LLVM/MSVC/x64 baseline, pass-statistics
  sanity). `x64-zig-v3-simv4` (`-DSHADERSTRESS_REALISTIC_V4`, explicit-only,
  never packaged) runs it as scalar-sim; the run log `Kernel config` line and
  ISA name say "V4 (test build)"; `--perf-stats` prints a `sim-v4` line.
- P059: V4 105.6 W vs V3 110.4 W (−4.7 ±0.7 W), jobs/s +32%. Open: user
  decision whether V4 replaces V3 (would break realistic score continuity and
  needs the V3 pin lifted).

## 2026-10-06 — P055–P058: 128-bit far stream adopted (+3.0 W scalar), power model corrected

- **Accepted: P058** — `SK_W == 2` kernels swap a contiguous 4-vector group
  `SynthFarGroup4(j)` (cursor advances 4 vectors/block, two new lines/block)
  instead of the P045 pair: scalar 136.6 → 139.5 W (+3.0 ±2.1 W; P056 +3.4,
  P057 +2.9 in earlier sessions), eff clock −15..−22 MHz, jobs/s −13%.
  AVX2 kernel instruction-identical (151.4 W). Scalar golden re-recorded
  `0x93b76b8c19837de7`; avx2/sim unchanged. Six new self-test checks.
- **Rejected: P055** wider repeated far groups (−3.7..−11.6 W at N = 8/16);
  P057 stride-8 skipping lines neutral. Experiment macros saved in
  `power-patches/P055-P057-far-experiments.patch`.
- **Model correction:** accessed bytes/s is not the driver; first-touch
  contiguous lines at low instruction cost are. Kernels are dispatch/L1
  bound (~3.6 IPC/core); software prefetch gives no speedup.
- Realistic sim: seed-independent cost, SMT 1.34×/core, AGU-bound bitvector
  loop + indirect-jump mispredicts. Remaining levers need user approval
  (pinned source or benchmark job distribution). Target still unmet.
- Diagnostics: run log `Kernel config` line and `--perf-stats` header now name
  the far-fill variant (`SYNTH_FAR_FILL_DESC`).

## 2026-10-06 — Safe synthetic buffer tuning and P051–P053 rechecks

- Fixed P045's far-vector mapping for non-power-of-two buffer sizes: at
  768 KiB/SSE2, the old XOR mapped vector 16384 to 28672, beyond the 24576
  vectors allocated. `SynthFarVector()` wraps the half-buffer offset; an
  `if constexpr` retains the original XOR expression for power-of-two sizes.
- Five arithmetic-only `TestSynthFarIndices()` checks cover bounds for both
  accesses, opposite halves, reversibility, unchanged power-of-two mapping,
  and the concrete overrun. No additional worker workload or hot-loop logging;
  existing buffer configuration and kernel-health diagnostics identify tuning
  builds. Default realistic/synthetic machine instructions and goldens match
  the original user binary. Full rebuild 14/14; full suite 188/188, ASan/UBSan.
- P051/P052 LTO levels 2/1: Zig linker interface rejects the option; matching
  LLVM builds emit unchanged workload instructions, so no power runs.
- Correction to earlier interpretation: P044–P050 do not prove that permitted
  realistic tuning is exhausted or that a workload change is necessary.
  Keep the realistic source pinned and treat rankings/models as provisional.
- P053 PGO recheck: Zig generation lacks its profiling runtime, so the
  comparison used LLVM controls plus current Zig, five repeats each (15 valid
  8+15 s windows). PGO 109.6 W versus LLVM 109.8 W, delta -0.1 +-3.0 W;
  Zig 109.7 W. Inconclusive; no power setting promoted. Realistic target
  remains open. Further experiments deferred for the user's weekly quota.
- Wiki semantic check: 51 relative links valid; no new/orphan pages. Current
  claims distinguish measured results, historical protocols and untested
  possibilities. Evidence/exports/profiles remain ignored local artifacts.
- Evidence: `audit/P051-index-preserved-build.log`,
  `audit/P051-index-full-tests.log`, `audit/P051-index-preserved-codegate.jsonl`.

## 2026-10-06 — Promotion rule: build.py defaults always compile the measured-best variant

- User instruction: "build.py by default should always compile the best variant"
  (confirmed scope: defaults carry the measured-best **settings**; A/B variant
  settings get promoted into the defaults when they win).
- `build.py`: strict aliasing made explicit (`-fstrict-aliasing`, P007c's
  accepted state — behavior-identical, goldens unchanged); the LTO decision
  extracted into `release_lto()` (on for release builds except Apple targets and
  the `win-v3-nolto` A/B arm) and used by both toolchain builders.
- New regression test `test_default_build_is_best_variant` pins the accepted
  flag set (`-O3 -funroll-loops -fstrict-aliasing -fno-math-errno ...`), forbids
  variant-only/measured-worse settings in defaults (`-mtune=*`, `-fno-strict-aliasing`,
  `-force-vector-interleave=1`, `-ffast-math`, profile flags), and asserts the
  LTO default, the measured knob winners (512 KiB x 1 round) and the P045
  far-swap fill in the default kernels.
- Docs: promotion rule added to [power runbook](../power-optimization.md)
  hard rules and [opt-audit](../opt-audit.md) build flags.

## 2026-10-06 — P045 far-swap streaming adopted (+3.2 W avx2); traffic-rate model; P044–P050

- **Accepted/adopted: P045 far-vector swap streaming fill** in `SynthKernel.inc`
  (second data cursor half a buffer away, re/im swaps at zero ALU cost):
  **+3.2 ±1.6 W avx2 (151.9 W) and +1.0 ±0.7 W scalar (136.3 W)** on the 5700X,
  five paired 8+15 s benchmark windows; reported side effect: benchmark scores
  drop ~25% (more data streamed per block). Goldens `0x1e986aef8e5e656e` /
  `0x658323a86c4d6bbd` recorded and cross-toolchain identical; realistic golden
  untouched; 181/181 tests.
- **Power model calibrated** (P044/P045/P046 + P004/P011 history): package
  power ≈ 0.5 W per % cache-traffic-rate change. Execution-pipe fill at
  constant bytes/block loses (P044 Hadamard fill −5.1 ±1.6 W scalar, P046 deep
  divider chains −4.2 ±0.9 W scalar); bytes/block up at near-constant block
  cost wins (P045). P047 (P044+P045 synthesis) deprioritized at its codegen
  gate (rotation chains cut the traffic rate 15% below P045). Model recorded
  in `opt-audit.md`.
- **"Don't trust the old verdicts" retests:** P050 strict-aliasing off is
  **−2.1 ±0.8 W** at ten pairs → P007c's direction confirmed in benchmark
  windows (keeps the default). P048 interleave-1 retest is **+0.0 ±0.8 W** at
  ten pairs → P028's +0.6 W point estimate was noise. P049 `-funroll-all-loops`
  emits identical workload instructions (codegen gate stopped).
- **Realistic target still unmet: 111.5 W vs 115–120 W.** The pinned sim's
  compiler/flag/codegen/scheduling space is now bounded at ±2 W (P028/P029/
  P031–P037/P040/P048/P050 + this round); closing the gap needs a
  workload-level change forbidden by the source pin without explicit user
  approval. Decision pending with the user.
- Evidence: `audit/power-measurements/P044-P046-arms-20261006-085504-11956-00/`
  (40 runs) and `P048-P050-realistic-20261006-093010-20724-00/` (30 runs);
  all 70 valid, 8+15 s each, 16 compute workers, background 1.8–9.3%.
  Rejected patches: [P044-dht-hadamard.patch](../power-patches/P044-dht-hadamard.patch),
  [P046-deep-chains.patch](../power-patches/P046-deep-chains.patch).

## 2026-10-06 — Measurement protocol simplified: 8+15 s per run, no batch budget

- User instruction: "always only 8s warm up and 15s actual test run, anything
  else is a waste of time", and the 600 s per-batch budget "doesn't make sense".
  Standing rule is now the per-run bound only: **8 s warm-up + 15 s measurement**
  (`--power-window 23`). Supersedes the 2026-10-05 6+15 s note and the
  2026-10-04 "no hour-long tests / ten-minute batches" rule.
- `scripts/power_measure.py`: warm-up default/max 6 -> 8 s, window cap 21 -> 23 s;
  `--max-load-seconds` planned-load budget and its pre-elevation refusal removed
  (planned load is still recorded/reported as information). CLI `--power-window`
  cap raised 21 -> 23 s (`src/app/CliArgs.cpp`).
- Regression coverage updated to the new contract: `tests/power_tool_tests.py`
  (8+15 s defaults, 23 s caps, no-batch-budget flow reaches elevation instead of
  refusing), `tests/run_tests.py` power-window CLI table (24 s rejected, 23 s
  accepted), `SelfTest.cpp` power-window case (23 s).
- Docs aligned on one protocol — they previously disagreed (runbook said 6+15 s
  while ledger/overview/docs/cli.md said 8+15 s): `AGENTS.md`,
  `power-optimization.md`, `power-ledger.md` (correction appended),
  `overview.md`, `docs/cli.md`, `CHANGELOG.md`. Historical ledger entries keep
  their recorded conditions; P039–P043 (6+15 s) remain valid paired evidence.

## 2026-10-05 — 6+15 s protocol enforcement, pair placement diagnostics, and P040–P043 audit

- Enforced user-specified 6 s warmup + 15 s measurement limit (`--power-window 21`, total 21 s max)
  across CLI (`CliArgs.cpp`), self-test suite (`SelfTest.cpp`), measurement scripts
  (`power_measure.py`, `measure.ps1`, `sweep_power.ps1`), and regression test suite
  (`power_tool_tests.py`, `run_tests.py`).
- Added pair placement diagnostics: `CoreOfLp()` in `Topology.h/.cpp`, `CountPairPlacement()`
  and atomic counters `s_pairsSameCore`/`s_pairsCrossCore` in `Verification.h/.cpp`, and
  periodic watchdog reporting in `Watchdog.cpp`. Probe runs confirm ~93% pairs execute cross-core
  and 7% on SMT siblings, with zero unpaired jobs.
- Added non-blocking fast role check in `Scheduler.cpp` `WaitForRole` before mutex acquisition,
  increasing scalar-sim throughput by +68 jobs/s (4545 to 4613) while keeping power draw neutral.
- P041 empirical baseline audit across all three toolchains at 6+15 s benchmark job mix:
  - AVX2: Zig v3 **151.5 W** (SD 1.0) -> IN TARGET BAND (145–155 W). (MSVC 150.7 W, LLVM 150.5 W).
  - Scalar Synthetic: Zig v3 **136.3 W** (SD 0.8) -> IN TARGET BAND (135–140 W). (LLVM 135.0 W, MSVC 133.4 W).
  - Scalar Realistic (`scalar-sim`): Zig v3 **110.9–112.2 W** (SD 0.5–1.2) -> 3–4 W short of target band (115–120 W). (LLVM 110.3 W, MSVC 107.8 W).
- Experiments P040 (function alignment 32/64 bytes), P042 (scheduler fast role check), and
  P043 (x86-64 baseline vs x86-64-v3) recorded; Zig v3 remains the best single binary.
- Rebuild 14/14 targets, 13 archives, full test suite 181/181 passed (sanitizers, ASan/UBSan, stress smoke runs, and invariant checks).

## 2026-10-04 — General no-LTO/dispatch and intermediate-buffer power checks

- P036 no-LTO on current Zig changes realistic machine code, preserves all
  goldens, but yields +0.0 ±2.0 W (five pairs): inconclusive. P037
  no-jump-tables changes code with identical goldens but loses 2.9 ±1.9 W:
  rejected. Neither flag retained.
- P038 tests the previously unmeasured 768 KiB one-round buffer: scalar
  −0.8 ±1.2 W, AVX2 −0.9 ±1.4 W (five pairs each), both inconclusive.
  Numeric health/self-tests pass; realistic checksum unchanged, synthetic
  checksums intentionally differ only in the isolated tuning snapshot.
  No production source/default/golden changes or added tests/logging needed.
- Same clean 87d5d48 Zig v3 baseline: **111.6 / 134.6 / 148.0 W**
  realistic/scalar/AVX2 (five runs each). Only AVX2 reaches its requested
  band in these windows; no global-optimum claim. Corrected P026's historical
  "below all three" interpretation: its 147.1 W AVX2 mean was already in band.
- 35 valid runs, two batches (345/460 s planned load), every run 8+15 s,
  all 16 compiler-sim/compute workers, zero decompression/RAM/I/O/errors.
  Background 1.3–7.1% with authorized light browser use. No exclusions;
  synthetic Tmax 93.6 C flagged, without claiming proven throttling.
- Evidence and repeat tables in [power ledger](../power-ledger.md).
  Fixed stale opt-audit advice about CPU-family defaults to match the user's
  general-tuning constraint. No changelog entry for rejected experiments.
- Final rebuild 14/14 (13 archives), full stress/sanitizer suite 181/181;
  restored Zig v3 `.text` byte-identical to measured baseline. Wiki semantic
  review and 40 relative-link checks passed; no new orphan pages.

## 2026-10-04 — General power tuning only; current user target ranges

- User requires **no architecture-specific optimizations/builds**. No CPU-family
  tuning (`-mtune=znver3`), specialized binaries or architecture-specific new
  optimization paths. Preserve existing selectable ISA compatibility tiers;
  prefer general compiler/code changes. Durable constraint in
  [power runbook](../power-optimization.md#hard-rules).
- Targets reaffirmed: realistic 115–120+ W, scalar synthetic 135–140+ W,
  AVX2 145–155+ W, ideally one binary. Light browser load authorized;
  existing background-load guard remains. Historical rankings are provisional.
- P029 O2 candidate stopped at codegen gate: identical realistic instructions,
  unchanged synthetic counts/goldens. P030 CPU tuning gracefully cancelled
  when the user clarified scope; only one pair, no acceptance/ranking claim.
- P031/P032, five paired repeats each: loop-vectorizer-off inconclusive
  (110.5 vs 111.0 W, −0.5 ±1.8 W); SLP-off rejected (108.9 W, −2.1 ±1.8 W).
  All 15 runs had zero auxiliary work/errors, 13–14 samples; background
  2.0–6.8%, Tmax 83.9 C. Neither flag retained.
- P033 default unrolling also emits identical realistic code; no power run.
  P034 Zig linker rejects general LTO alignment option. P035 LLVM backend
  alignment is inconclusive (+0.8 ±2.4 W, three pairs). All goldens intact;
  no setting retained. This round used 552 s total planned manual full load.
- All power runs use benchmark job sizes, 16 compute workers, zero
  decompression/RAM/I/O, bounded 8+15 s windows. Existing runtime/checksum
  coverage and diagnostics are sufficient for rejected flags; no source changes.
- Final standard rebuild 14/14, 13 archives; full stress/sanitizer suite
  181/181. Restored LLVM/Zig v3 `.text` equals measured baselines. Wiki links,
  tables, source anchors and protocol/target claims reviewed; no new orphan pages.

## 2026-10-04 — Bounded benchmark compiler ranking; P027 rejected, P028 inconclusive

- Benchmark job mix only (all 16 compute workers, 8+15 s windows, no
  auxiliary work). P026 rechecks current sources: Zig v3 is the best single
  binary — realistic +1.4 ±0.8 W (111.8 W), scalar +1.6 ±1.1 W (134.6 W),
  AVX2 +0.5 ±1.2 W inconclusive (147.1 W) vs LLVM; MSVC worse or tie-break
  worse everywhere. No target is met. Full tables in the
  [ledger](../power-ledger.md#P026--Current-compiler-ranking-in-bounded-benchmark-windows-\(completed\)).
- P027 (SSE2-only extra integer mixing on the Zig baseline) rejected:
  scalar −2.3 ±1.4 W (131.8 vs 134.0 W). Sources/goldens restored
  (14/14 rebuild, 181/181 stress+sanitize); patch saved as
  [P027-sse-mix.patch](../power-patches/P027-sse-mix.patch).
- P028 (vectorizer interleave 1 for the pinned realistic sim) inconclusive:
  +0.6 ±1.7 W (110.3 vs 109.8 W). Codegen gate passed (realistic 1110 →
  1057 insns, reordered popcount/hash loop) with unchanged goldens on all
  three toolchains. Plumbing kept as `*-interleave1` regression configs.
- Next baseline: P027-zigref (Zig v3, 111.8 / 134.6 / 147.1 W); gaps to
  115/135/140+ W are −3.2/−0.4/−0+ W. No code changes retained; release
  defaults unchanged.

## 2026-10-04 — Benchmark job-mix power windows; historical protocol audit

- User requires compiler-sim/compute workers only, benchmark job mix, zero
  decompression/RAM/I/O, and no workload longer than 8 s warm-up + 15 s sampling.
  New CLI `--power-window` keeps benchmark mode/ISA and caps duration at 23 s,
  forces auxiliary work off and emits no score/hash. Normal GUI benchmark stays
  180 s. Measurement tool/wrappers default to benchmark job mix, five 8+15 s
  repeats, no preheat; reject longer windows and plans above 600 s before UAC.
- [Protocol audit](../power-ledger.md#2026-10-04-protocol-audit-compiler-sim-threads--benchmark-job-mix-only)
  marks earlier steady-mode comparisons as historical screening, not benchmark
  rankings. Retest promising/close variants; defer P003's large-loss variants.
  P011's completed benchmark evidence remains valid; current all-mode bounded
  reference and compiler rankings need remeasurement.
- P023's completed one-pair AVX2 benchmark, before the new time cap: candidate
  147.72 W vs P011 baseline 149.77 W (-2.05 W), clocks 4194/4196 MHz, samples
  140/142, both errors zero. One pair is inconclusive, but does not establish
  P023 superiority or >150 W GUI benchmark draw. No further 180 s measurements.
- Regression coverage checks CLI duration/role/ISA preservation, original
  benchmark contract, invalid combinations, exact measurement launch args,
  window caps, budget/sweep/preheat accounting and refusal before elevation.
  Diagnostics log the job mix, compute-only roles and duration. Source-pinned
  realistic sim and synthetic algorithms/goldens unchanged. All 14 targets rebuilt,
  13 archives, full stress/sanitizer suite 181/181. P025 runtime confirmation:
  three valid 23 s runs, 14 samples/window, zero auxiliary work/errors/hash;
  realistic/scalar/AVX2 109.75/133.03/147.34 W in one LLVM v3 binary. One run
  per mode, not an established ranking or repeatability result. Current compiler
  rechecks follow using the corrected protocol; no long measurements.

## 2026-10-04 — P023 not retained; no hour-long power tests

- Wide-only divider decoupling: 50 valid short runs, five pairs per unchanged
  workload and 15 AVX2 pairs. Combined AVX2 151.8 vs 150.4 W (+1.4 ±1.5 W),
  effective clock -22 ±20 MHz; fresh ten-pair AVX2 session alone inconclusive
  (+0.6 ±1.5 W, -11 ±4 MHz). No established watt improvement.
- User stopped the hour-long benchmark plan. Measurement and occupancy helper
  stopped; partial first run retained, no completed benchmark result. Revert
  candidate source/goldens; retain its patch and complete short evidence in the
  [ledger](../power-ledger.md). P011 remains the accepted build.
- [Runbook](../power-optimization.md) now requires short, bounded load batches
  around ten minutes or less. One-ISA screens first; sustained checks select
  an ISA and repeat count explicitly. Do not chain batches into an hour of load
  or turn inconclusive evidence into a target claim.
- Candidate screening: 14/14 builds, 163/163 stress/sanitizer tests, unchanged
  realistic source/checksum and scalar golden; strict FP/numeric health intact.
  Restoration rebuilt 14/14 targets and passed 163/163 stress/sanitizer tests;
  LLVM v3 machine code equals measured P011. Patch application and wiki links
  checked; detailed verification/evidence in the ledger.

## 2026-10-04 — P018 divider change rejected globally; wide-only retry next

- 30 valid short runs, five paired repeats across all modes. Scalar loses
  2.3 ±1.1 W; AVX2 power is unchanged within uncertainty (-0.2 ±0.7 W),
  but effective clock drops 46 ±5 MHz at similar process occupancy.
  Realistic +0.2 ±2.0 W, unchanged pinned source/checksum.
- Reject universal decoupling and restore accepted source/goldens. P023
  will preserve SSE2's network and test decoupling only on wide x86 kernels.
  AVX2's tie-break result is not a watt improvement or benchmark target proof;
  temperatures reached 96.0 C, requiring benchmark confirmation of any winner.
- Candidate built 14/14 and passed 163/163 with sanitizers/cross-toolchain
  goldens. Numeric health unchanged; one DIV/eight wide FMAs/no wide spills.
  Existing P005 patch reproduces the idea; [ledger](../power-ledger.md) has
  new one-round values, conditions and local evidence. Restoration rebuilt
  14/14 and passed 163/163; release machine code matches measured P011.
  Removed stray ledger fences so historical entries render as Markdown.

## 2026-10-04 — P016 alignment rejected; P017 Zig inconclusive

- 45 valid short runs, five paired repeats per mode. Alignment lost
  2.0 ±1.5 W scalar, with no established realistic/AVX2 benefit. Zig gained
  only 0.8-0.9 W per mode, inconclusive; no new accepted winner or target claim.
- Both preserve all goldens and finite, bounded data. Alignment candidate
  passed full 163/163 with sanitizers; Zig self-test 68/68 and cross-toolchain
  goldens passed. AVX2 retains eight FMAs, one DIV and no wide spills.
- Disassembly confirms native loop placement changes; realistic code stayed
  the same size and did not gain aligned loop targets through LTO. P020 now
  tracks a separate linker-backend alignment test. Background 1.5-8.8%,
  highest temperature 95.0 C; no readings discarded or occupancy-normalized.
- Release defaults never changed, `.text` still matches measured P011.
  Next: P018 divider-feedback decoupling on the changed one-round baseline.
  Detailed results/evidence in [power-ledger.md](../power-ledger.md).

## 2026-10-04 — P015 1 MiB buffer inconclusive, restored 512 KiB

- Five paired short repeats on P011: scalar 134.4 vs 135.6 W (-1.1 ±1.3 W),
  AVX2 147.5 vs 148.8 W (-1.3 ±1.8 W). No established improvement; restore
  the 512 KiB default and prior goldens. P011 remains the measured winner.
- 1 MiB screening built all 14 targets and passed 163/163 with sanitizers,
  cross-toolchain goldens and unchanged pinned realistic source/checksum.
  Finite bounded data and energy preserved; one DIV/eight wide FMAs/no wide
  spills. Restoration rebuilt 14/14 targets and passed 163/163 with sanitizers;
  restored LLVM v3 machine code matches measured P011. Details in
  [power-ledger.md](../power-ledger.md).
- Next: P016 loop alignment for realistic codegen, P017 current Zig ranking,
  P018 divider retry after one-round change, P019 SSE2 integer mixing.

## 2026-10-04 — P008 PGO inconclusive; P012 compiler ranking reversed; PGO scope fixed

- P008/P012: 45 short runs (five paired repeats, three modes, three builds) on
  top of P011. PGO changes -0.2/-0.2/+0.3 W are within noise. Current MSVC
  loses 3.6 W realistic and 1.9 W scalar versus LLVM; AVX2 tie-break is worse.
  Restore normal LLVM compilation; P011 remains the accepted power baseline.
- PGO builds exposed explicitly hot AVX-512 becoming cold in an AVX2-host
  profile. Native synthetic objects now exclude profile generation/use while
  main/realistic code retains it. Two mocked compiler-plan regression checks
  fail before the fix and pass after. Build diagnostics name the scope.
- Local read-only occupancy trace gives means around 94-96%, with individual
  windows 90.52-97.29%. A 90.52% AVX2 window still drew 148.1 W. No earlier
  low AVX2 cluster reproduced; do not attribute it to background activity.
  Realistic short power (113.9 W) is not the benchmark target result (106.8 W).
- Full experiment details/evidence: [power-ledger.md](../power-ledger.md).
  Next: P015 1024 KiB streaming buffer and P016 64-byte loop alignment.
- Final normal release rebuild: 14/14 targets and 13 archives; full
  `python tests/run_tests.py --stress --sanitize` passed 163/163 after scope
  diagnostics. Restored LLVM v3 machine code matches measured P011. Wiki links,
  source anchors and current-versus-historical power claims reviewed.

## 2026-10-04 — P011 one-round benchmark confirmation; P005 reverted

- One synthetic butterfly round replaces two with the same 512 KiB buffer.
  Ryzen 7 5700X, 16 workers, 180 s benchmarks: scalar 131.3 vs 115.1 W
  (+16.1 ±1.9 W, three pairs); AVX2 139.4 vs 128.0 W (+11.4 ±10.2 W,
  ten pairs). Realistic stays 106.8 W in the same LLVM v3 binary.
- Seven AVX2 runs sustain 146.9-148.6 W; three low runs remain in the mean.
  The old baseline also has low runs. Cause unknown; P013/P014 investigate
  input streams and process occupancy. Early-versus-late traces do not support
  warmup alone as an explanation. Sensors reached 93.5 C; actual BIOS thermal
  limit remains unverified. All requested wattage targets remain unmet.
- Deliberately updated synthetic goldens and eight-FMA codegen expectations;
  pinned realistic checksum/source unchanged. Existing round/buffer logging
  and numeric-health checks cover configuration and live-data diagnostics.
  P005 divider-feedback change was inconclusive and reverted; source patch
  retained in the ledger. Full results: [power-ledger.md](../power-ledger.md).
- Next: P008 realistic PGO and P012 compiler ranking on the new kernel.
- Final verification: 14/14 release targets rebuilt; `python tests/run_tests.py
  --stress --sanitize` passed 161/161, including UBSan/ASan and cross-toolchain
  goldens. Reviewed current wiki routing/design claims against source and results.

## 2026-10-03 — P004 Zen 3 FADD pipes active: +4.4 W AVX2 (accepted), timestamp monotonicity fix

- P004 (`P004-fadd` vs `P004-base` LLVM v3, 3 ISAs x 5 interleaved repeats, 16 threads):
  AVX2 package power +4.4 ± 0.8 W (133.3 W vs 128.9 W, decisive accept), effective clock
  -14 ± 6 MHz (heavier workload per cycle backs off boost), throughput +26 jobs/s (269 vs 243).
  Scalar (-0.3 W) and scalar-sim (-0.4 W) tied within noise and clocks tied within 1 MHz.
  Mechanism: `SynthKernel.inc` separated vector scaling by `kk` and twiddle rotation into
  explicit `SK_ADD`/`SK_SUB` operations alongside FMADD/MUL. Instead of computing `kk*x` twice
  in FMA on FP0/FP1, `kk*x` is computed once on FP0/FP1, and addition/subtraction execute
  on Zen 3 dedicated FADD pipes (FP2/FP3) in parallel, activating all 4 FP execution pipes.
  Codegen audit: wide kernels shift from 48 FMA / 0 spills to 16 FMA + 32 MUL + 16 ADD + 16 SUB
  (80 FP ops total, 48 on FP0/FP1, 32 on FP2/FP3; 0 spills).
- Golden checksum: scalar and scalar-sim identical; avx2 re-recorded from 0x809cbbbe4712cf23
  to 0x72c9ed423773e060. Tests: 161/161 green incl. UBSan/ASan.
- Tooling/logging fix: `PublishPower` (`src/core/PowerMeasure.cpp`) now enforces strict
  timestamp monotonicity (`now = g_lastPublishedTick + 1` if within same 15.6 ms Windows
  timer tick), and `scripts/power_measure.py` accommodates distinct same-tick readings
  without falsely flagging duplicate readings.
- Next in backlog: P005 integer network restructuring, P008 PGO, P000 benchmark validation.

## 2026-10-03 — Handoff: power session paused, state ready to resume (P001-P007 done)

- Working tree is clean at 5775881; `run_tests.py` 121/121 and `--stress --sanitize`
  161/161 green. Measured so far (all short-mode A/B on the 5700X, all in the ledger):
  P001 toolchain choice (MSVC = power baseline, LLVM = release baseline),
  P002 SLP codegen (noise — fix kept for throughput), P003 buffer/rounds (512 KiB x 2
  default wins by 7-22 W), P006 znver3 (rejected, thermally capped), P007 flag trio
  (nounroll/nolto noise, strictalias accepted +1.9 W sim and now the default).
- To resume: read [power-ledger.md](../power-ledger.md) (backlog: P000 benchmark
  validation, P004 FADD pipes, P005 integer network, P008 PGO, P009 scalar integer
  scheduling, P003b/P010 retries) and [power-optimization.md](../power-optimization.md)
  (runbook), rebuild with `python build.py`, re-snapshot the baseline (old P002-llvm
  etc. snapshots record 2936987-era binaries — reuse only if `SNAPSHOT.json` GitHead
  equals HEAD and is clean), and continue one-change A/B per the runbook. Unused local
  snapshots `P002-msvc-base` (dirty, never measured) and `P004-base` (fresh LLVM build
  at 5775881, clean, never measured) sit in `audit/power-baselines/` (git-ignored):
  keep `P004-base` as the next kernel baseline, delete `P002-msvc-base`.
- Last verified: 2026-10-03. Next agent: take P000 or P004, set the ledger row to
  `running` before measuring, and record background load per the runbook.

## 2026-10-03 — P007 flag trio done: strict aliasing +1.9 W sim (accepted), unroll/LTO noise

- `win-v3-nounroll` and `win-v3-nolto` vs LLVM v3: all ISAs within noise (keep both
  defaults — faster cycles at identical watts). `win-v3-strictalias`: scalar-sim
  +1.9 W significant at the same clock, no thermal cap, others within noise —
  accepted; jobs/s +25% too (more score AND more watts). Caution: enabling TBAA
  makes the sim's `reinterpret_cast` alignment blocks TBAA-sensitive; sanitizers
  re-run clean, but future edits near those casts must re-verify. Full tables in
  the ledger. Next: P004/P005 kernel work, P008 PGO.

## 2026-10-03 — P006 `-mtune=znver3`: rejected (only +1.7 W avx2, thermally capped)

- `win-v3-znver3` vs LLVM v3 (3 ISAs, 5 repeats): sim/scalar within noise, avx2
  +1.7 W — but both avx2 arms sat at 91+ C Tmax, so the delta may be cooler drift,
  not workload current; never accept a thermally capped ISA without a benchmark-mode
  retest. Screening (`--perf-stats`) had predicted the opposite direction (faster
  avx2, slower sim/scalar), another warning. `znver3` stays a comparison build only.
  Full table in the ledger. Next: P004/P005 kernel work, P007 flag trio for the sim.

## 2026-10-03 — P001 toolchain A/B: MSVC draws most on synthetics; evidence-dir ACL fix

- First full-load A/B session ran (short mode, 3 toolchains x 3 ISAs x 5 repeats, ~15 min):
  MSVC +6.4 W scalar / +3.3 W avx2 vs LLVM (both significant, paired t-CI), -1.5 W
  scalar-sim; Zig within noise of LLVM everywhere. MSVC is the new power baseline for
  kernel/knob work (P002 SLP comparison next); absolute targets still need benchmark mode.
  Ledger entry P001 records the per-repeat numbers (taken from the relayed elevated log).
- Tooling bugs found by the session: (1) evidence dirs created by the elevated child were
  Administrators-owned via `tempfile.mkdtemp` 0o700 → results.csv unreadable afterwards
  (fix: plain `mkdir()` dirs inheriting audit/'s DACL; regression test
  `test_evidence_dirs`; validated by the readable P002-aclcheck session); (2) the summary
  always compared against the first `--exe` arm (fix: `--baseline` names any `--exe`
  candidate, unknown names fail fast; P001's printed table used MSVC as base, deltas
  re-expressed vs LLVM in the ledger). Both fixes covered by `tests/power_tool_tests.py`.

## 2026-10-03 — P002 SLP spill codegen: no package-power effect, fix kept for throughput

- P002 (`x64-llvm-v3` vs `-slp`, scalar+avx2, 5 repeats) is inconclusive on power
  (+0.2 W avx2, -0.0 W scalar, both far below the 1 W threshold; clocks within CI),
  so the disassembly-predicted spill cost does not reach the package rail — likely
  L1-contained traffic (new backlog item P010). The `-fno-slp-vectorize` default is
  kept regardless: identical watts at 15-18% fewer cycles per block is strictly more
  benchmark score per watt, and checksums are identical. Full numbers in the ledger.

## 2026-10-03 — P003 buffer x rounds: the 512 KiB x 2 default wins by 7-22 W

- Sweep (`--sweep`, LLVM win-v3, scalar+avx2, 3 repeats): 128x2 / 128x4 / 512x4 all
  lose 7-22 W vs the 512 KiB x 2 default on both ISAs (all significant, paired t-CI).
  The L2-overflow hypothesis was backwards — spilling past L2 is what draws current:
  more rounds starve the load/store + integer side (power AND jobs/s fall), a smaller
  buffer replaces L3/memory pressure with L2-resident traffic. Default kept (no code
  change); MSVC knob transfer untested (ranking assumed shared). Full table in the ledger.

## 2026-10-03 — Short power runs: 1 s streaming sensor readout, 8 s warmup + 15 s window

- Trigger: user asked whether ~8 s warmup + 15 s measurement is enough (was 30 s + 150 s
  benchmark runs, ~1 h per A/B experiment).
- Blockers found: ShaderStress relaunched PowerReader per reading (~6.5 s cadence, 1 s of
  every ~6.5 s observed) and the watchdog (250 ms loop) logged only the latest cached
  reading, so readings could be merged/skipped; benchmark mode is fixed at 180 s by the CLI.
- Fix: `PowerReader --stream 1000` (contiguous 1 s windows until stdin closes; exits 1 if the
  first reading has no package power), one persistent reader per run in `PowerMeasure.cpp`
  (shutdown: close stdin, bounded wait, terminate fallback; restart with back-off if it dies
  mid-run), `PowerSampleQueue` so every reading is logged (overflow counted and logged).
- `power_measure.py --mode short` (default): steady all-compute (same `SetWork(cpu, 0)`
  layout as benchmark; fixed 12k jobs vs the benchmark's 5k-500k mix), 30 s preheat, 8 s
  warmup + 15 s window, 5 repeats, >= 80% readings and <= 3 s gaps. `--mode benchmark` keeps
  the 180 s run for absolute numbers. Ledger P000 = validate the short protocol.
- Verified (elevated, 1 thread, 14 s steady run, other user load present): 13 readings,
  gaps 0.81-1.13 s, clean shutdown (15.1 s wall), no PowerReader left running; one-shot and
  bad-argument reader modes behave. The pre-run one-shot read 108 W / 4488 MHz effective from
  the user's other workload: the background-load guard matters.

## 2026-10-03 — Power optimization runbook, ledger, effective clock capture, UAC self-elevation

- Trigger: user wants any agent told "continue power draw optimization" to know how to
  change, measure and document power experiments (benchmark mode, all threads; targets
  5700X: scalar-sim ~115 W, scalar ~135 W, AVX2 ~140-145 W; higher power and lower effective
  clock = better), one isolated change per experiment incl. compiler/flag changes, and
  UAC handling (this machine: `ConsentPromptBehaviorAdmin=0`, silent elevation).
- New pages: [power-optimization.md](../power-optimization.md) (runbook + decision rules),
  [power-ledger.md](../power-ledger.md) (reference system, current best, backlog P001-P008,
  entry template). AGENTS.md routes the trigger phrase there.
- Probe (idle, elevated): LHM 0.9.6 exposes `Cores (Average Effective)` (196-198 MHz idle),
  `Core (Tctl/Tdie)`, `Core (SVI2 TFN)`, per-core `(Effective)` clocks on the 5700X.
- PowerReader now primes, waits a 1 s window and prints `watts effMHz tempC vcoreV`;
  `ParsePowerReaderOutput` (locale-free, rejects `121,3`) feeds `CpuPowerSample`; log line
  gains `eff_mhz= temp_c= vcore_v=`; dashboard/GUI show `141 W | eff 4425 MHz | 81 C`.
- `power_measure.py`: UAC relaunch (`power_host.py`, ShellExecuteExW runas, log relay,
  stop file), `--exe a,b` interleaved A/B, `--snapshot` (audit/power-baselines, records git
  state + `changes.patch`), paired-delta summary with t-CI and verdicts, `--summarize`,
  background-load guard, all logical CPUs by default, all three ISAs by default, CSV in the
  session dir (no more root `sweep_results.csv`). Recorded SHA-256 now hashes
  `ShaderStress.exe` (it hashed the `.com` launcher before, which did not identify builds).
- Verified: elevated end-to-end check (silent UAC, relay, exit code passthrough, 1-thread
  15 s run logging `eff_mhz=486 temp_c=79.4 vcore_v=1.319`). No full-load session run.

## 2026-10-03 — Kernel codegen fix (no SLP), native MSVC build, power measurement tooling

- Trigger: user reports 16-thread benchmark AVX2 ~122 W on a Ryzen 7 5700X (target
  140-150 W; SSE2 130-140 W; realistic ~115 W), PBO limits open, <= 90 C.
- Finding (disassembly of the shipped `bin/x64-llvm-v3`): SLP packed the kernels' integer
  chains into ymm/zmm, spilling three ymm registers per block; the 128-bit kernel ran
  ymm integer code on v3. Fix: `scripts/build_kernels.py` compiles the two kernel sources
  as native objects with `-fno-lto -ffp-contract=off -fno-slp-vectorize`. Verified 0
  ymm/zmm stack ops in all x64 builds; `win-v3-slp` reproduces the old spills.
  Power effect unmeasured (user to run `scripts/sweep_power.ps1` elevated).
- Native MSVC v3 comparison build (`scripts/build_msvc.py`; VS 18 / MSVC 14.51 here).
  First attempt compiled the AVX-512 kernel in its own `/arch:AVX512` file: dumpbin showed
  it exporting `Rotl64`/`Mix64`/`std::clamp` COMDATs (linker may pick any copy ->
  potential AVX-512 code on AVX2 CPUs). Rejected; all objects use `/arch:AVX2` and the
  kernels stay in `SynthKernelsX86.cpp`. Portability: `MulHi64` (`__umulh`), CPUID
  wrappers, `__rdtsc`, `wWinMainCRTStartup`, clang-only pragmas guarded. Not archived.
- MSVC C4244 exposed per-byte `ToNarrow`/`ToWide` truncation (UTF-8 console; `--threads ı`
  parsed as 1; Linux temp paths). Now real UTF-8 conversions in `core/Common.cpp`.
- Power: `SampleCpuPower()` returns watts + acquisition tick, drops readings > 15 s old;
  watchdog logs `Power sample: elapsed_ms=.. watts=x.y jobs=..`; PowerReader prints with
  invariant culture (German locale printed `121,3`, `atof` read 121).
- `scripts/power_measure.py` replaces the old sweep/measure logic (warmup by sample time,
  failed/gappy runs rejected, shuffled repeats, per-run evidence, `-tuning` outputs).
- Comparison builds now vary one flag each (`-nounroll` no longer also drops
  `-fno-strict-aliasing`); new `znver3`, `nolto`, `strictalias`, `slp` variants.
- Tests: `test_build_comparisons`, `test_kernel_codegen`, `test_power_measurement`;
  self-tests for `MulHi64`, UTF-8 conversion, look-alike digit rejection; `--stress` also
  verifies golden checksums of the Zig and MSVC v3 builds.

## 2026-10-03 — Repository layout: src/<area>/, resources/, docs/, scripts/, toolchains/

- Sources moved with `git mv` into `src/{core,workloads,engine,app,launcher}`; headers
  included as `"<area>/<file>.h"` with `-Isrc` (`SynthKernel.inc` stays a same-directory include).
- `resources/` (icon + rc; windres/zig rc run with cwd `resources/`), `docs/cli.md`
  (was `cli-report.md`), `scripts/` (`sweep_power.ps1`, `measure.ps1` resolve the repo root
  as their parent dir), toolchains moved to git-ignored `toolchains/` (`build.py`
  `toolchain_dir()` falls back to the old root location).
- `lhm-deps/` intentionally stays at the root: `build.py` (also in older checkouts)
  downloads `.../Shader-Stress/main/lhm-deps/*`.
- Tests run binaries with cwd `bin/test-work/` (no more `ShaderStress.log` in the root);
  new `test_invariant_repo_layout` rejects stray root sources.

## 2026-10-03 — Repository published to GitHub (origin/main)

- `origin` = https://github.com/aufkrawall/Shader-Stress.git; local branch renamed
  `master` -> `main`, tracking `origin/main`.
- Local history had no common ancestor with GitHub main (local started from a v3.5.4
  snapshot). Joined with `git merge -s ours --allow-unrelated-histories` (tree = local),
  so the push was a fast-forward and GitHub tags 1.0-3.5.x / releases stay valid.
- Before publishing, `git filter-repo --invert-paths --path .opencode/ --path audit/`
  rewrote the (unpublished) local history: both folders are git-ignored and three commits
  contained an absolute local user path. Outgoing range checked with gitleaks + trufflehog
  (0 findings) and a personal-marker grep (0).
- `lhm-deps/` (served to `build.py` from GitHub main) synced from GitHub: adds
  `PawnIO_setup.exe`; `SHA256SUMS.txt` there has CRLF line endings (parser strips them).
- From now on every push must pass the post-commit checks in
  `llm-wiki/secret-leak-prevention.md` (gitleaks over `origin/main..HEAD`).

## 2026-10-03 — v3.6.0: verified, bounded kernels; paired job verification; scheduler/testers rewrite

Root causes found (all confirmed, see `llm-wiki/opt-audit.md` and `verification.md`):
- Synthetic SSE2/AVX2/AVX-512 kernels overflowed to `inf` after ~0.05-0.16% of each job
  (feedback `r = r*1.000001 + stored r`); scalar IDIV chains collapsed to 0
  (`--perf-stats` result `0x7ff0000000000000`). AVX2 was latency-bound on its GPR chain
  (~0.31 FMA ops/cycle). All 2026-05/06 power comparisons were therefore confounded.
- Only golden checks (~1% of work) were verified; decompression/RAM/IO never.
- `build.py --sanitize` never applied the sanitizer (`SANITIZER_MODE` not `global`), so
  sanitizer "tests" ran release binaries. Real UB then found: `Rotl64` counts >= 64 and
  `>> 64` in the realistic sim rotate (fixed; golden checksum unchanged).
- Dynamic mode re-created the 512 MiB IO file / 16 GiB RAM allocation on every toggle and
  blocked `SetWork` while joining; idle workers polled `sleep_for(1ms)`; jobs were not
  preemptible; phases 7/8 always used CPU 0/1; phase 13 was a constant 2-thread loop.
- `--threads 2` steady mode had 0 compute workers (RAM+IO reservation).

Changes: new unitary butterfly kernels (`SynthKernel.inc`), paired verification
(`Verification.cpp`, `Worker.cpp`), topology-aware pinning (`Topology.cpp`), event-driven
scheduler with preemption + core-cycle mode (`Scheduler.cpp`), verified RAM/IO testers,
LZ decompression workload, crash reports + PDB/debug symbols, strict IEEE FP, CLI split
and new options, `--self-test`, rewritten `tests/run_tests.py`, llm-prompt-templates
default integration (secret-leak gate, changelog, debug-tools pages, discovery script).

Verification: 13/13 release targets build; `python tests/run_tests.py --stress --sanitize`
all green (UBSan + ASan run the self-test). Single-thread `--perf-stats` (5700X): AVX2
~1.67 FMA-pipe ops/core-cycle (83% of peak) vs 0.31 before.

Open: package power not measured (needs elevated `sweep_power.ps1`); AVX-512 kernel
untested on hardware; Linux/macOS binaries not executed.

Older entries: [archive/2026-05-to-06.md](archive/2026-05-to-06.md).
