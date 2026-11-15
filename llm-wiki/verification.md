# Error Detection and Verification

Last verified: 2026-10-08. Stale-risk: low.

## Summary

A stability test is only as good as its error detection. Since 3.6.0 every unit of work
is checked; before that only ~1% of compute jobs were (golden values) and FP kernels ran
on `inf`, which masked errors.

## Mechanisms

| Mechanism | Covers | Source anchors |
|---|---|---|
| Paired jobs | Every compute job: `NextComputeJob` hands out sequence numbers; pair id = seq >> 1 determines seed and complexity, so two consecutive jobs compute the same problem, normally on different cores. Results meet in `PairTable`: pending first results keyed by the full pair id (ordered map, cap `kMaxPending` = 65536, oldest evicted and counted only beyond that), identity = workload type + seed + complexity; `JobSpec::run` (run seed) separates stragglers of a previous job stream. An aborted job calls `PairTable::Cancel` (releases the finished partner or leaves a tombstone). Until 2026-10-08 it was a 1024-slot table indexed by `pairId % 1024`: a delayed partner's pending result was overwritten by a colliding pair and a real mismatch went unreported. | `src/engine/Verification.cpp: NextComputeJob, PairTable::Submit/Cancel`; `src/engine/Worker.cpp: RunComputeJob` |
| Mismatch resolution | Third run on the detecting core decides: reproduces own result -> suspect peer; matches peer -> suspect self; third value -> self non-deterministic. Logged with both CPUs, checksums and a `--repro` line. | `Worker.cpp: ResolveMismatch` |
| Golden values | Synthetic kernels: seed 42, complexity 1000. Scalar-sim (since 2026-11-15): `SIM_GOLDEN_SEED` 68, `SIM_GOLDEN_COMPLEXITY` 20000, a job that compiles all 6 shader size classes and spills (self-test asserts `classMask == 0x3F`, spills > 0, pins checksum `0xe560917093a72630`; the (42, 1000) job compiles only classes 0-1, no spills). Computed at startup on the main thread (`GoldenInputFor`); per-worker interval `GoldenInterval(mode, workers, type)`: 128 jobs (64 benchmark, 8 core-cycle and 1-2 dynamic threads), scalar-sim x4 (benchmark x8 = 512: ~0.28% of the scored time). Catches faults common to all cores. | `Common.cpp: InitGoldenValues, GoldenInputFor`, `Worker.cpp: GoldenInterval` |
| Decompression | Every pass decodes one 256 KiB LZH chunk (Huffman + LZ, matches into earlier chunks) and compares its hash with the original chunk's. A mismatch is attributed (since 2026-11-15): compressed chunk re-hashed (changed: RAM), decoded history chunks re-hashed (changed: RAM), then decoded again from the stored block (right: transient CPU fault, wrong: persistent CPU fault); the original copy is re-hashed too. The log names chunk and fault; the cycle restarts and the dataset is rebuilt after the job. | `DecompressJob.cpp: RunDecompressJob, Attribute`, `Worker.cpp: RunDecompJob` |
| RAM | Address-dependent pattern (`PatternWord`), moving inversions, passes of fill (even: ascending, odd: descending with streaming stores), sequential verify and dependent random reads (16 interleaved chains; odd passes read randomly first), random-order inversion (every 64-byte line once via a coprime stride: verify, write complement), sequential complement verify, and on x64 a write-then-immediate-read burst (streaming stores per 4 KiB block, fence, verify) (`RamPassPhases`, kernels in `RamPatterns.cpp`, since 2026-11-15). Passes run in slices on the RAM worker slot and resume after interruptions. Mismatches are reported right after the 8 MiB step that found them (`ReportNew`; `reported`/`reportedRecords` prevent double counting); until 2026-10-08 they were only reported when a pass finished, and a stop/mode change (`ReleaseRamTesters`) discarded them. Verify accumulates differences per 4 KiB block (`RAM_VERIFY_BLOCK_WORDS`) and re-reads a block with a hit: every word still wrong is one error, bits seen only by the first read are one extra **transient** error per block (`PatternError::transient`, mask in `actual`); before 2026-11-15 a clean re-read returned 0 and the error was lost. The re-read usually hits the cache, so "transient" means a fault between cache and register, not a DRAM fault. | `RamStress.cpp: RunRamTesterSlice, RunStep, ReportNew`, `RamPatterns.cpp`, `AuxStress.h` |
| Storage | 4 KiB-block-tagged pattern file (`--io-path <dir>` / GUI folder field: the drive under test; volume logged), random uncached reads of 4 KiB-1 MiB (64 KiB most common) at queue depth 16 (sector size queried, not assumed), every word checked; serviced between the stream slot's decompression passes. Unless `--io-readonly`, a budget (~2 GiB/h, logged) rewrites random 64 KiB chunks with a per-chunk generation (`IoGenerationSeed`); reads verify against the generation the streamer last wrote, so lost writes and corrupted writes show up. A mismatching segment is re-read uncached and classified: **transient** (re-read clean: transfer/buffer error), **stale** (data equals the previous generation: lost write) or **persistent** (device data wrong); stale/persistent chunks are quarantined until rewritten. Failed writes make a chunk unverifiable until rewritten. 8 consecutive read/write failures disable I/O for the run (logged). Windows: overlapped `FILE_FLAG_NO_BUFFERING`; Linux (O_DIRECT + io_submit) and macOS (F_NOCACHE + POSIX AIO) back ends are cross-compiled only: **unverified at runtime**. | `IoStress.cpp: IoStreamer, Classify`, `IoBackend.h`, `IoBackendWin.cpp`, `IoBackendPosix.cpp`, `Worker.cpp: RunStreamJob` |
| Repro | `--repro` runs a job twice on one thread and compares (exit 5 on mismatch). | `CliRun.cpp: RunReproCommand` |

## Invariants

- Bit-reproducibility: strict IEEE FP (no `-ffast-math`), `#pragma clang fp contract(off)` in kernels, FTZ/DAZ set per thread, single NOINLINE dispatcher. SSE2 uses separate mul/add; FMA ISAs use explicit FMA intrinsics.
- Kernels are unitary (|w| = k = 1/sqrt 2): energy is preserved (self-test asserts drift < 1e-9), values stay bounded (|x| ~ 2.4 max observed), and any perturbation persists to the checksum (`SynthChecksum`, multiply/rotate over raw bits).
- Aborted/preempted jobs are never counted or verified (`CurrentJob().stopped`); they cancel their pair so the partner is not left pending.
- Job admission: `WaitForRole` returns the role and the assignment generation it read (generation first); `AdmitWork` stores both and `BeginJob` / `JobAdmitted` revalidate them, so a pause or role change published between admission and job start parks the job / stops it before it computes (until 2026-10-08 `BeginJob` re-snapshotted the new state and the job ran on).
- Detected errors reach the global counters when detected, never only at the end of a unit of work that can be interrupted.
- Error counters: `g_App.errors` (total) plus per-source and per-logical-CPU counts (`ReportHardwareError`, `AddHardwareErrors`, `FormatErrorCpus`).

## Diagnostics / failure modes

- `CPU ERROR: result mismatch ...` / `golden value mismatch ...` / `decompression output mismatch ...` / `RAM ERROR: ...` / `I/O ERROR: ...` lines in `ShaderStress.log`.
- `Health:` line every 60 s with pair/golden/decompress/RAM/IO counters; `unpaired` counts results never compared (partner aborted, ISA switch between the two executions, straggler of a previous run), `pending` the first results waiting for their partner, `(evicted N)` appears only if the pending cap was hit — expected small, not an error.
- `RAM ERROR: tester N pass P <fill|verify|random> offset ...` per listed word (up to 8 per pass), `transient read error: tester N pass P verify offset X (4 KiB block) flipped bits M, re-read clean` per transient block, then a pass total line; `RAM tester N released mid-pass: ...` when a stop interrupts a pass (errors already reported).
- CLI exit code 5 when any error was counted.

## Open questions

- A defect that corrupts both executions identically (e.g. a broken unit on every core) is only caught by golden checks; their interval is a trade-off.
- `unpaired` could grow under extreme preemption churn; not observed in smoke runs (0 unpaired in a 23 s dynamic run). `pending` should stay near the number of compute workers; a steadily growing value would mean partners are lost.
