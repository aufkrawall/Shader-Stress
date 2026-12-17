# Changelog

## Unreleased

Target version: 3.6.0 (`VERSION`).

### Fixed

- **Dynamic mode: oversized jobs could use up a core's turn in the single-core phases.** Job sizes vary like real shaders, and a rare very large one could outlast the time a core gets and end unchecked. Jobs are now limited in size while only one or two threads compute, so every core finishes several checked jobs per turn (a simulation of the job mix puts the compute time lost this way at 2-4% instead of 8-14%).
- **RAM testers got less memory the later they started.** Each measured the free memory itself after the earlier ones had taken theirs, so Steady mode on a 32-thread CPU tested about 54% instead of 70% of it. The size is now fixed once at the start of a run, also when the mode is switched during a run.
- **Steady mode only tested RAM from the last cores** as well, for the whole run. Its testers are now spread over the CPU: over both CCDs, and over P- and E-cores on hybrid CPUs. They stay where they are during a run, so the load remains constant.
- **Dynamic mode only tested RAM from the last cores:** the E-cores on hybrid CPUs and, on typical two-CCD CPUs, only the second CCD. The testers now sit on different cores in each phase and reach all of them.
- **RAM: errors found by the random reads were always reported as stored errors.** They are now read a second time from memory like in the other phases, so a one-time read error is reported as transient. The verified amount also includes these reads.
- **Storage reads ran one at a time on Windows** despite a queue depth of 16, because the handle that creates the test file kept it in the system cache. Dynamic and Steady mode now reach about 2350 instead of 850 MiB/s on an NVMe drive (970 EVO, one storage worker). The log shows how many reads completed ahead of an older one, which stays 0 if reads are serialized.
- **The fixed decompression reference was only checked in the decode-only mode.** Every worker now starts with the reference corpus and repeats it every 16 datasets in Dynamic and Steady mode too, so a decoder that is wrong in a repeatable way is compared with a known result.
- **Storage reads paused while decompression data was rebuilt.** For about 15-18 ms every few hundred milliseconds nothing refilled the read queue, and a load pause could not stop the rebuild either. Reads are now serviced and pauses honored between rebuild steps.
- **Core Cycle and single-core phases compared each core only with itself.** With one compute thread, both runs of a job landed on the same core, so a core that is wrong in the same way every time passed unless one of the fixed reference checks happened to hit the fault. The next core now repeats recent jobs of the previous one; if two cores disagree and each reproduces its own result, a third core decides and the faulty CPU is named (`Cross-core checks` in the final results, `CPU ERROR (decided)` in the log). These repeats are counted as jobs. The benchmark is unchanged.
- **Dynamic mode: the single-core sweep never ran every instruction set on every core** on CPUs with 12, 24 or 48 cores. The sweep position and the instruction-set choice repeated together, so each core of a 24-core CPU only ever got one of the three load types (12 cores: two). The load type now changes after each complete sweep over all cores.
- **RAM verification ran at less than half speed** in the AVX2 (v3) builds since the retry-evidence change: the check loop stopped using vector instructions. It is back to about 26 GiB/s per core from 11-12 (Ryzen 7 5700X, one thread, Zig and LLVM builds) with the same evidence per bad word.
- **RAM error retries could be answered by a CPU cache.** After a mismatch the affected memory is now evicted from all cache levels before the second read (x64), so "transient" versus "stored" describes the memory itself. The random-order inversion phase classifies a bad line the same way before overwriting it.
- **RAM: early verification could read from the cache on CPUs with a large L3** (for example stacked-cache models): the check followed the fill by a fixed 32 MiB. The distance now is at least the size of the largest L3.
- **RAM and storage retry evidence** retains the exact word from the first RAM read and distinguishes changed data from identical corruption on an I/O retry. Failed transfers report the native error code and byte count.
- **RAM tester: an error seen by only one read was ignored.** The verify step re-read a chunk after a mismatch to locate the bad word; when the re-read came back clean, the error was dropped. Verification now rechecks the affected 4 KiB block and retains the exact word offset, first value, and bits absent on retry.
- **Benchmark score depended on when the end of the 180 s window was noticed.** The window was cut at the first 250 ms check after 180 whole seconds, and jobs finishing in between still counted. The window now ends at an exact deadline: a job counts only if it finished before it, the result file's job range is fixed by the jobs that started before it, and each minute's rate counts the jobs that finished in that minute (rounded instead of truncated). Online scores and minute rates can differ slightly from earlier builds. Changing the ISA during a running benchmark in the GUI now restarts the benchmark instead of mixing two workloads in one result.
- **`--perf-stats` showed 0 for the realistic V5 live-in statistics** (the counters were never filled); they now report the average and peak live-in set per machine block.
- **Realistic V5 allocated a heap buffer for every compiled shader** in its phi-copy lowering; it now reuses a per-thread buffer like the rest of the compiler model. Results are unchanged; power effect not measured.
- **RAM errors could be lost when a test stopped.** A mismatch was only reported when the RAM tester finished its whole pass; stopping, switching modes or quitting mid-pass discarded it and the error count stayed at zero. Mismatches are now reported as soon as the 8 MiB step that found them completes (each one counted exactly once).
- **A real CPU result mismatch could go unreported.** Paired results waited in a 1024-slot table indexed by pair number; when one execution was delayed (a large job, a parked job), a later pair landing in the same slot overwrote the waiting result and the comparison never happened. Pending results are now kept per pair until their partner arrives; aborted jobs release their partner explicitly. The health line now also shows `pending` results.
- **Dynamic mode: jobs could ignore a pause or a role change.** If a load step paused workers, or took a worker's role away, in the instant between the worker picking up its role and starting the job, the job ran anyway (through the whole pause, or under the old role). Jobs now re-check their admission when they start and park or stop before computing.
- **Dynamic mode: a manual ISA choice applied only at the next phase** (up to 8 seconds later), also when switching back to Auto. It now applies to the next job.
- **Realistic compiler sim (V5): loop unrolling** left values merged after a loop (exit-block phis) on the first iteration's copy instead of the last. The V5 golden checksum is unchanged; a new unit test checks the unrolled values.
- **Power comparisons (`scripts/power_measure.py`) could compare against the wrong baseline:** deltas referred to whichever build the shuffled schedule ran first (with the default seed, the second `--exe` of a two-build session), and re-summarizing a CSV repeated that. The first `--exe` (or `--baseline`) is now fixed up front and recorded in `session.json` and each result row.
- **Power verdicts followed the documented rule only partially:** two paired runs could already give a verdict, and a 1 W floor let a clear power loss below 1 W be decided by the clock tie-break (e.g. -0.8 +-0.05 W was rated "tie-break better"). Verdicts now need five pairs, and the power confidence interval decides before clocks are considered.

- **Jumpy jobs/s display:** the live rate counted jobs finished in each 1-second window, and the benchmark's deliberately shader-like job sizes (occasional jobs 10-40x larger) made it swing by about ±6% (simulated with the benchmark job mix). It is now averaged over a sliding 10-second window in benchmark mode (2 seconds in other modes), about ±2%. Benchmark minutes, scores and hashes are unchanged. The CLI's final "Avg Rate" now reports the whole-run average instead of the last second.

- **Synthetic buffer tuning:** prevent out-of-bounds far-vector loads and stores
  at supported non-power-of-two sizes such as 768 KiB. The default 512 KiB
  mapping and all existing golden checksums stay unchanged.
- **Power measurement workflow:** use the GUI benchmark job mix with only compiler-sim compute workers in bounded windows (8-second warm-up plus 15-second measurement), with no decompression, RAM or I/O. The new CLI `--power-window` stops after at most 23 seconds without producing a benchmark score/hash; the normal GUI benchmark remains 180 seconds. A conclusive comparison is five paired runs per build judged by a 95% confidence interval; one session compares a baseline with at most two candidates (the tool refuses longer sessions unless explicitly overridden). Runs where other processes used more than 10% CPU during the window are repeated automatically (measured per window via a Windows job object) instead of failing the session. Explicitly requested legacy steady-mode measurements are labeled as unsuitable for GUI benchmark claims.
- **Profile-guided builds:** keep native synthetic ISA kernels independent of host-specific profiles. Training on an AVX2 host no longer marks the unsupported AVX-512 kernel cold against its explicit hot annotation; the main program and realistic workload retain profiling.
- **Synthetic AVX2/AVX-512/SSE2 kernels no longer run on infinity.** Their values overflowed to `inf` within the first ~0.05-0.16% of every job, so the FMA units spent >99.8% of the run on constant data (minimal switching) and computation errors were absorbed instead of detected. The scalar kernel's integer chains also collapsed to zero. The new kernels stay bounded with full-entropy mantissas (verified by `--self-test` and `--perf-stats`).
- **Most work was never checked for errors.** Only ~1% of compute jobs were compared against golden values; decompression, RAM and I/O results were not checked at all.
- **Dynamic mode load steps were blurred.** Idle workers polled every 1 ms (up to ~15 ms on default Windows timers) and running jobs could not be interrupted, so 50/100/500 ms on/off patterns did not produce sharp transients.
- **Dynamic mode rewrote the 512 MiB I/O temp file and re-allocated up to 16 GiB of RAM on every I/O/RAM toggle** (several times per second in some phases), causing heavy SSD writes and multi-second scheduler stalls. Both testers are now created once per run.
- **Few-thread runs had no compute workers.** With `--threads 2`, steady mode reserved both slots for RAM/I/O testers.
- **Single-core phases always used the same core** (CPU 0/1, i.e. one physical core).
- **Undefined behaviour** in the realistic compiler sim's rotate (`>> 64`) and in `Rotl64` (counts >= 64); output is bit-identical to before (golden checksum unchanged).
- **`int` overflow** of the scalar kernel's iteration count for large `--repro` complexities.
- **`python build.py --sanitize` built normal binaries** (the mode flag never took effect), so sanitizer tests never ran sanitized code; sanitizer output also went nowhere on Windows.
- **Linux I/O tester silently idled on tmpfs** (`O_DIRECT` rejected); it now falls back to cached reads with page-cache eviction and uses `$TMPDIR` or `/var/tmp`.
- **x86-64-v3/v4 packages crashed silently on CPUs without AVX2/AVX-512** (illegal instruction in a static initializer, even for `--version`). They now print which package to use and exit with code 3.
- **Crash dumps** were never written on Windows (SEH path compiled out) and would have been full-memory dumps including the RAM test buffer.
- **Synthetic kernels lost register space to compiler auto-vectorization.** LLVM's SLP vectorizer packed the integer multiply/rotate network into vector registers, so the AVX2 hot loop of the x64-v3 build spilled and reloaded three 256-bit registers per block, and the 128-bit (SSE2) kernel executed 256-bit integer code on v3 builds. The kernels are now built without SLP and outside LTO; disassembly of every x64 build shows no 256/512-bit spills (checked by the test suite). Effect on package power: not yet measured.
- **Text with non-ASCII characters was truncated byte-wise** in console output, the wizard and Linux temp paths; numeric options accepted look-alike characters (`--threads ı` ran with 1 thread).
- **Power readout lost its decimals on systems with a decimal-comma locale** (e.g. German Windows).
- **Power readout timestamp collisions during rapid sensor reads**: when LibreHardwareMonitor returned multiple readings within the 15.6 ms Windows timer tick resolution, `PublishPower` now guarantees strictly monotonic acquisition timestamps, preventing spurious duplicate-timestamp errors during high-load power measurements.

### New

- **Hardware errors that Windows reports itself (WHEA) are logged and shown** on Windows: corrected CPU, memory and PCIe errors leave every result right, so the checks cannot see them, but they are often the first sign of an unstable fabric, cache or memory setting. The live views and final results show the number, the log has the CPU (APIC ID), bank and status. They do not count as errors and do not change the exit code, because some PCIe devices report them on healthy systems.
- **Dynamic mode has a RAM phase:** right after the hottest phases, one RAM tester runs on every fast core for 8 seconds, enough to load the memory controller fully. Before, at most 2 testers ran on a 16-thread CPU, always next to other work. One loop now has 15 phases and takes 2 minutes.
- **Dynamic mode drops from hot all-core load to one or two cores at maximum boost,** about once a second in its light-load phase, like the end of a shader-compile queue. The phase used to start from silicon that had already cooled down.
- **Core Cycle on Auto now runs every load type on each core:** compiler sim, decompression, light and heavy SIMD, each as constant load and as short bursts from idle. It used to run only the widest SIMD ISA at constant load, which lowers the boost clock and can hide undervolt and Curve Optimizer faults. A chosen ISA still runs alone and constantly. The log has one summary line per core visit.
- **The storage-only test now streams compressed data like a game.** Workers read compressed blocks from the drive, check them as stored and unpack them straight from the transfer buffer; a wrong result is reported as a storage, RAM or CPU fault depending on where the data went bad. Raw pattern reads, the full-file sweep and rewrites continue beside it. CPU load rises from about 4% to 30% at full drive speed (about 2.4 GiB/s on a 970 EVO, Ryzen 7 5700X, 16 workers); the drive remains the limit, so a slower drive means less load. Package power not measured.
- **`--mode storage`** runs the storage-only test from the command line (default 15 s).
- **Package power for every run and every Dynamic phase.** All modes now report average CPU package power at the end (it used to be decode-only and benchmark), and each Dynamic phase summary in the log adds average power, effective clock and highest temperature, so a load shape that draws little power or throttles is visible. Needs admin rights and the power sensor on Windows, as before.
- **GUI workload and thread controls** let you run only decompression, shader compilation, I/O stress, or RAM stress with a selected number of workers.
- **Decode-only diagnostic** runs verified decompression on all selected workers or one physical core, with a reusable corpus seed, fixed-reference checks, per-stage timings, and average package power when available. Storage queue depth is adjustable with `--io-depth`.
- **Verifiable benchmark results (groundwork for an online leaderboard):** every benchmark run now writes `ShaderStress-result.json` next to the log, and the result report shows an **online score** (all finished jobs over the 180 s window, in jobs/s), the **average CPU package power** over the window (when the power sensor is available, i.e. with admin rights) and **efficiency** (jobs/s per W). The file carries a proof of the work: a cryptographic commitment to every job result plus 256 randomly sampled jobs that a verifier can recompute. Nothing is uploaded; the file contains no user or machine names (CPU model, thread count, OS/architecture and build only). The GUI score (best minute) and the hash are unchanged. New CLI options: `--challenge <token>` derives the run's jobs from a leaderboard challenge, `--bench-window <sec>` scores a shortened window for testing (marked incomplete). Power windows (`--power-window`) write no result file.
- **Benchmark hash SS4 now includes online score and power:** the shareable code (`SS4-` + 22 characters) carries the minute rates plus the online score, average CPU power (efficiency is derived when decoding) and whether the run was a complete 180 s window with a leaderboard challenge. `--verify` and the GUI hash check show these fields; legacy `SS3-` codes still decode. Like before, the code is only tamper-evident against typos, not signed: the result file is what proves a run.
- **`--verify-result <file>`:** checks a result file's proof end to end: commitment, sampled positions, Merkle paths and the unfinished jobs, then recomputes every sampled job with this binary (about 170 jobs; seconds, parallel with `--threads`). Fabricated job results are rejected even when the file is otherwise self-consistent. The leaderboard verifier will run this same command. Exit code 4 on failure.
- **New realistic V5 workload, now the default Scalar (Realistic) load:**
  every build's Realistic Compiler Sim now runs a DXIL-style shader-compiler
  model instead of the V3 sim. Scalar (Realistic) benchmark scores and
  hashes are not comparable with earlier versions; `python build.py
  x64-zig-v3-simv3` builds an unpackaged comparison binary that still runs
  the unchanged V3 sim. The model uses a shared
  corpus of LLVM-bitstream shaders compiled per pipeline variant, with
  bitstream reading, real-sized IR objects, a NIR-style lowering pipeline,
  combine/CSE/DCE optimization loop, divergence analysis, liveness,
  scheduling, register allocation and emission. In its first version, on a
  Ryzen 7 5700X it measured 118.0 W versus V3's 110.0 W (five paired 8 s +
  15 s benchmark windows, 16 threads); scores are not comparable with V3.
  It replaces the earlier V4 test build (105.6 W). A realism upgrade now
  uses real DXIL opcodes and semantics, 4096 always-different pixel and
  compute shaders without dead code, exact constant folding and real driver
  lowering passes; measured 114.3 W versus 117.1 W before the upgrade (same
  method), with about 22% fewer jobs per second (more work per shader).
  The back end now compiles to GPU machine code like a real driver: AMD
  GCN (GFX9)-style instruction selection with scalar/vector register
  classes, register allocation, phi copy lowering, memory wait counters and
  real binary encodings. Measured 111.5 W versus 114.3 W before this step
  (same method; less than half the jobs per second, more work per job).
  Loop optimizations (invariant code motion, full unrolling), GPU-style
  execution-mask handling of divergent branches and loops, and a machine
  code optimizer followed: 111.9 W, about the same as the previous step.
  Realistic memory behavior (per-thread size-class allocator, instructions
  as individual heap objects, string and hash maps, SHA-1 cache keys)
  completes the upgrade at 110.0 W versus 114.8 W before the GPU back end
  (same method; jobs per second about a third of the pre-upgrade build).
  That matches V3's 110.0 W from the first comparison (separate sessions,
  not a paired comparison). The back end now also works like AMD's ACO
  compiler in two more ways: all machine instructions of a compile come
  from one growing buffer in creation order (instead of scattered heap
  blocks), and a scheduler moves memory loads earlier so their latency
  overlaps other work, without letting register use cut the number of
  waves the GPU could run (about 17% fewer memory waits in the generated
  code). Scalar (Realistic) results and scores change again; measured at
  about 110 W by the user (manual test, not a paired comparison). The hot
  code (per-opcode handlers, encoders, instruction selection) now also runs
  from eight copies, giving the workload the large code footprint of a real
  driver compiler (722 KiB instead of 235 KiB), so CPUs with bigger
  instruction caches and stronger front ends are rewarded as in real shader
  compiles; results are unchanged, scores drop by roughly 7-9% on a Ryzen 7
  5700X (single-thread `--perf-stats`). Power stays at about 110 W (user's
  manual test, not a paired comparison). Register spilling is now real:
  when a shader needs more registers than the GPU has, the compiler stores
  values to scratch memory (vector registers) or to lanes of a reserved
  vector register (scalar registers) and reloads them before each use,
  instead of silently reusing register 0. Large shaders now pay a real
  compiler's spill cost (extra allocation rounds, liveness and spill code:
  about 1.3% more machine instructions over the corpus); Scalar (Realistic)
  results and scores change again, by roughly 7-9% fewer jobs per second on
  a Ryzen 7 5700X (single-thread `--perf-stats`). Power effect not measured.

- **Redundant job verification.** Every compute job is executed twice, normally on two different cores, and the results are compared. On a mismatch the job is re-run to name the faulty CPU, and the log gives a `--repro` command.
- **Per-CPU error attribution** in the GUI, CLI dashboard, final results and log ("Error CPUs: CPU 6 (core 3) x2").
- **Core Cycle mode** (`--mode corecycle`, GUI button): one compute thread per physical core in turn, at maximum single-core boost, with configurable `--dwell`. Intended for finding per-core instability such as unstable Curve Optimizer / undervolt settings.
- **Verified RAM tester**: address-dependent patterns with moving inversions, full write+verify passes and dependent random reads, reporting offset, expected/actual value and flipped bits. Two tester threads on systems with 8+ logical CPUs.
- **Verified storage tester**: block-tagged pattern file, random uncached 256 KiB reads, every word checked.
- **Realistic decompression workload**: an LZ77 (LZ4-style) decoder with overlapping matches and wild copies; every pass is checked against the original data's hash.
- **CLI options** `--threads`, `--no-ram`, `--no-io`, `--no-decompress`, `--ram-mb`, `--io-mb`, `--dwell`, and `--self-test` (built-in unit tests).
- **Exit code 5** when CPU, RAM or I/O errors were detected (for scripted overnight runs).
- **Crash reports** on Windows (`Crash_*/crash_info.txt` with workload/seed/repro line plus a compact minidump) and richer crash output on Linux/macOS.
- **Debug symbols** for release builds: `ShaderStress.pdb` (Windows) and `shaderstress.debug` (Linux), not included in the archives.
- **Native MSVC comparison build** (`bin/x64-msvc-v3`): built by `python build.py` when Visual Studio's x64 C++ tools are installed (`python build.py msvc` requires them). Strict IEEE FP and bit-identical results to the Clang builds; not part of the release archives.
- **Compiler comparison builds** that change exactly one setting: `win-v3-znver3`, `win-v3-nolto`, `win-v3-strictalias-off` (pre-P007c `-fno-strict-aliasing` default; `win-v3-strictalias` stays a compat alias), `win-v3-slp` (old kernel codegen), `win-v3-interleave1` (vectorizer interleave 1 for main/LTO code; native kernels unchanged), alongside `win-v3-nounroll` / `zig-v3-nounroll`.
- **Power measurement tooling** (`scripts/power_measure.py`, wrappers `scripts/measure.ps1`, `scripts/sweep_power.ps1`; manual only): runs short A/B runs (8 s warmup + 15 s window over continuous 1 s sensor readings) or the full 180 s benchmark on all logical CPUs, requests UAC elevation by itself for the sensor readout, compares a pinned baseline build against candidates in interleaved shuffled repeats and reports paired power and effective-clock differences with confidence intervals, sweeps buffer size x rounds across LLVM, Zig and MSVC builds without touching release binaries, refuses to measure on a busy system, filters warmup by sensor timestamp, rejects failed runs and sensor gaps, and keeps every run's log as evidence.
- **Effective clock, temperature and core voltage readout** next to package power (log, CLI dashboard, GUI), e.g. `141 W | eff 4425 MHz | 81 C` (Windows, admin, via LibreHardwareMonitor). Readings are now continuous 1 s averages instead of a 1 s snapshot every ~6.5 s.
- **Kernel codegen audit**: `python scripts/kernel_codegen.py` reports FMA count, vector width, divides and register spills of the synthetic kernels in built binaries.

### Improved

- **Building from source is faster:** `build.py` now compiles the files of an LLVM or MSVC target in parallel instead of one after another. On a Ryzen 7 5700X all 14 targets take about 2 minutes instead of 3:18, and a sanitizer build about 25 seconds instead of 2 minutes. The generated code is identical. The log shows when each target finished.
- **Decompression checks more data per second:** literals and matches are now copied in fixed 16-byte steps, as fast real decoders do, instead of with length-dependent copies. Decoding is about 19% faster in the Zig AVX2 build and 42% faster in the LLVM one (Ryzen 7 5700X, one thread). Decoded data and checksums are unchanged; power effect not measured.
- **Dynamic mode runs the light SIMD load at 1-2 threads too.** The light-load and single-core burst phases now go through compiler sim, heavy and light SIMD within each phase; they used to alternate only the first two, one per loop.
- **Dynamic mode decompresses at maximum single-core boost.** The light-load, burst and single-core phases now also run the decompression workload on 1-2 threads (a third of each core's visit in the sweep), the situation in which unstable CPUs often fail while unpacking game assets.
- **Faster random-order RAM inversion:** more lines are fetched ahead, so the write-heavy phase moves more data: 7.2 instead of 4.7 GiB/s per core with the LLVM v3 build (5700X, one thread, idle system). Power effect not measured.
- **Decompression and RAM hot loops** use wider copies for eligible LZ matches and fetch upcoming cache lines during random-order RAM inversion. The checks still verify the same decoded bytes and RAM patterns.
- **RAM coverage starts during the initial fill** on large ascending passes, and the incomplete-pass report includes unique bytes checked against the initial pattern.
- **Storage coverage** includes a deterministic sweep beside mixed random reads. Completed rewrites queue an immediate readback, and all write attempts count against the rewrite budget.
- **Decompression workers decode like a game-asset decompressor.** Literals and match tokens are now Huffman-coded (canonical, length-limited, four interleaved streams decoded through a lookup table before the LZ stage), and each thread's 4 MiB dataset is split into 16 chunks of 256 KiB whose matches reach up to 4 MiB back into earlier chunks (24-bit offsets). Datasets mix text, binary records, float arrays and incompressible data, are regenerated every 4 jobs instead of every 32, and input and output buffers move to new alignments as they are reused. A chunk decodes in ~0.35 ms (5700X), so the I/O streamer that runs between decodes keeps most of its throughput (3-second smoke runs: 5.0-5.9 GiB read vs 5.9-6.9 GiB before). Power draw is not measured.
- **Decompression errors say what failed.** A wrong decode is decoded again and its inputs are re-hashed: the log names the chunk and whether it was a transient or persistent CPU fault, or the compressed data or an earlier decoded chunk changed in memory (counted as a RAM error).
- **The storage tester behaves like a game streaming from disk.** It reads 4 KiB-1 MiB blocks (64 KiB most common) at queue depth 16 with the drive's real sector size instead of one fixed 256 KiB size, and the log shows reads/s next to MiB/s. Unless `--io-readonly` is given it also rewrites random 64 KiB chunks (budget ~2 GiB/hour, logged; each chunk carries a generation number), so lost, stale or corrupted writes are detected, not only bad reads. `--io-path <dir>` and a new GUI folder field choose the drive under test; the log names the volume. A bounded 3-second smoke run on the dev machine did ~10,800 reads/s (~1.7 GB/s); on Linux (`io_submit`) and macOS (POSIX AIO) the new async back ends are compile-tested only. Power draw is not measured.
- **Storage errors are classified.** A mismatching read is re-read uncached and logged once as **transient** (the re-read is clean: transfer or buffer error), **stale** (the device returned the previous generation, a lost write) or **persistent** (data wrong on the device); chunks that are wrong on the device are excluded until rewritten.

- **RAM tester stresses writes, not only reads.** Every pass now also inverts the whole buffer in random cache-line order (verify each line, write its complement, then verify the complement sequentially) and, on x64, runs a write-then-immediate-read phase with non-temporal stores (DRAM write-to-read turnaround; skipped and logged on other architectures). Odd passes fill top-down with non-temporal stores and read randomly before the sequential verify, so data sits longer while its neighbours are accessed. Every word is still verified and passes still resume after interruptions.
- **RAM tester covers more memory on big systems.** Steady mode tests 70% of free RAM without the former 16 GiB cap (dynamic mode keeps the cap for its 8-second phases); systems with 24 and 32+ logical CPUs run 3 and 4 tester threads (2 from 8 as before); the tested memory is locked against paging where the OS allows it (`VirtualLock`/`mlock`, outcome logged).
- **Security audit and secret tool installer helpers with test coverage:**
  - Added `tools/install-security-audit-tools.ps1` and `tools/install-security-audit-tools.sh` from upstream templates for optional portable installation of `gitleaks` and SAST/audit tools without system mutations.
  - Added automated test suite coverage (`tests/test-installer-wizard.ps1`, `tests/test-generic-debug-discovery-integration.ps1`) integrated into `python tests/run_tests.py`.
  - Documented installer usage in `tools/README.md`.
- **Tool discovery documentation and security override examples:**
  - Added `tools/README.md` documenting the non-mutating Windows debug-tool discovery helper (`tools/discover-debug-tools.ps1`), its outputs (`debug-tool-manifest.json`), and path resolution order.
  - Merged security audit and secret scanner overrides (`GITLEAKS_PATH`, `TRUFFLEHOG_PATH`, `CHECKSEC_PATH`, `SEMGREP_PATH`, `OSV_SCANNER_PATH`, `FLAWFINDER_PATH`) into `tool-paths.example.env` to align with the mandatory secret-leak prevention workflow.
- **Agent instructions and discovery test coverage synchronized with upstream templates:**
  - Synchronized `AGENTS.md` with upstream `llm-prompt-templates` (commits `fdc6a2b`, `1bbdd1c`, `bfafdd5`, `338ae94`), adding the test application and process lifecycle contract (`## Test apps and computer use`), economical logging guidelines, task-splitting into reviewable small commits, and deeper change verification.
  - Added automated unit test coverage for `tools/discover-debug-tools.ps1` (`tests/test-debug-tool-discovery.ps1`) integrated into `python tests/run_tests.py`.

- **Dynamic mode redesigned to find unstable hardware faster.** One loop now takes about 2 minutes (14 phases x 8 s, was 16 x 10 s) and covers each instability trigger once, with random parameters per loop (the pattern seed is logged):
  - **Right load per phase (ISA "Auto"):** the heavy synthetic AVX2/AVX-512 load gets the largest share (~64% of compute phases: heat, current, load steps, pulses, ramp). The realistic compiler sim (~24%) and light SSE load (~12%) rotate with it per loop in the light-load and single-core phases, where undervolt / Curve Optimizer instability usually appears at maximum boost (a heavy load lowers boost clocks there). An explicitly chosen ISA still applies to every phase.
  - **New: synchronized fast load pulses.** All cores switch between full load and a low-power spin on a shared clock (20 ms, 5 ms, 1 ms and 250 µs periods, random duty), producing package-wide current steps far faster than the old 50 ms minimum.
  - **Work across load steps is verified instead of discarded.** On/off patterns pause running jobs in place and resume them; previously the job running at each switch was aborted and never checked. Measured on a 5700X: 0 aborted jobs in all pulse and on/off phases.
  - **New phases:** idle-to-full load steps, SMT mix (compiler sim and decompression on the two threads of each core), single-core bursts from idle, light-ISA pulses.
  - **Stronger checks at light load:** with 1-2 compute threads, results are compared against reference values every 8 jobs (was 128), because both runs of a pair then share one core.
  - **Diagnostics:** a per-phase summary in the log (jobs, aborted jobs, verified pairs, reference checks, paused jobs, errors, RAM/I/O verified) so errors can be attributed to a load shape; the health line counts aborted jobs.
  - Benchmark, steady and core-cycle modes are unchanged. Detection speed against known-unstable hardware has not been measured yet.
- **RAM and I/O testers keep their CPU threads fully busy without extra threads.** Previously the I/O tester issued one uncached read at a time and its thread sat blocked in the kernel most of the run (measured: ~22% CPU on a 5700X with NVMe), so a fully assigned CPU never reached 100% load. Both testers ran as extra floating threads on top of the pinned workers. Now every tester occupies one pinned worker slot (one thread per logical CPU, no oversubscription):
  - **I/O:** the I/O slot decompresses (like game asset streaming) and services 8 queued asynchronous uncached reads between decompression passes (Windows). Every word of every read is still verified. The pattern file is also written between passes instead of blocking a thread. Linux/macOS still use one synchronous read per pass.
  - **RAM:** the dependent random-read phase now walks 16 independent chains instead of one, so the core keeps many DRAM misses in flight (5700X single thread: 133 vs 12 M verified reads/s), and each pass does 8x as many random reads. Interrupted passes resume instead of restarting.
  - **Measured (5700X, steady, 6 threads, 512 MiB RAM/I/O):** all six threads 96-100% busy (before: I/O ~22%); I/O throughput ~4x (47.7 vs 11.4 GiB verified in the same run length). Power effect: not measured.
  - With very small `--threads` values, testers that do not fit get no slot (logged) instead of running as extra threads; at least one compute worker always remains.

- **Higher scalar (SSE2) synthetic power draw:** the 128-bit kernel's far
  data cursor now streams two new cache lines per block instead of swapping
  the previous block's data back. Measured +3.0 W (136.6 → 139.5 W package
  power) on a Ryzen 7 5700X in three separate sessions of five paired
  8 s + 15 s benchmark-job-mix windows (16 compiler-sim threads). The AVX2
  kernel is unchanged. Scalar benchmark scores drop ~13% (more data per job
  unit), and the scalar golden checksum changes to `0x93b76b8c19837de7`.

- **Build defaults are the measured-best variant:** `python build.py` always compiles the measured-best configuration. Strict aliasing is now set explicitly (`-fstrict-aliasing`, the accepted P007c setting measured at +1.9 W on the realistic sim; behavior-identical) alongside the already-default unrolling, LTO and isolated strict-FP synthetic kernels with the P045 streaming fill. Comparison variants (`win-v3-nounroll`, `*-interleave1`, etc.) remain single-setting A/B arms and get promoted into the defaults when they win. A new regression test pins the accepted flag set and knob defaults (512 KiB buffer x 1 round) so the best configuration cannot silently drift out of the default build.

- **Higher synthetic package power via far-vector swap streaming:** every synthetic work block now also swaps the real/imag halves of two vectors half a buffer away — a second data cursor streaming through the cache at zero ALU cost, raising streamed bytes per block ~50% for ~6% more instructions. Measured on a Ryzen 7 5700X: AVX2 +3.2 ±1.6 W (148.7 -> 151.9 W) and SSE2 +1.0 ±0.7 W (135.3 -> 136.3 W), five paired 8+15 s benchmark-job-mix windows with all 16 workers, no run discarded (ledger P045). Benchmark scores drop ~25% because each block deliberately streams more data (378 -> 284 jobs/s on AVX2). Synthetic golden checksums change and were verified identical across all toolchains; realistic results stay bit-identical.

- **Higher synthetic package power:** one butterfly round per buffer load/store raises Ryzen 7 5700X benchmark power from 115.1 to 131.3 W for scalar synthetic (+16.1 ±1.9 W, three paired runs) and from 128.0 to 139.4 W for AVX2 (+11.4 ±10.2 W, ten paired runs). Measurements use all 16 workers, 180 s runs and a 148 s window after warmup (ledger P011). Seven AVX2 runs sustained 146.9-148.6 W; lower runs remain in the average. Realistic scalar stays at 106.8 W. Synthetic checksums and benchmark scores change; results remain identical across the tested compilers.
- **Synthetic kernels rebuilt as unitary radix-4 butterfly networks** (FFT-like, store-every-result over a 512 KiB/thread buffer) with an independent integer multiply/rotate/divide network. Single-thread `--perf-stats` on a Ryzen 7 5700X: AVX2 issues about 5x more FMA-pipe operations per cycle than 3.5.4 (about 83% of peak), and SSE2 about 2.7x more FP operations per cycle. Package power was not measured in this change; use `sweep_power.ps1` (elevated) to measure and tune.
- **Synthetic kernel butterflies utilize dedicated FADD execution units**: in `SynthKernel.inc`, vector scaling by `kk` and twiddle rotation are computed with explicit `SK_ADD`/`SK_SUB` operations alongside FMADD/MUL. On Zen 3 (Ryzen 7 5700X), this keeps dedicated 256-bit FADD execution units (FP2/FP3) fully active in parallel with FMA/MUL (FP0/FP1), increasing measured AVX2 package power by +4.4 ± 0.8 W (133.3 W vs 128.9 W, short A/B, 5 interleaved repeats, all 16 logical CPUs; ledger P004) with -14 MHz effective clock and +26 jobs/s.
- **Topology-aware thread placement**: one thread per physical core before any SMT sibling, fastest cores first on hybrid CPUs (Windows EfficiencyClass, Linux `cpu_core`/`cpu_atom`/`cpu_capacity`), honouring the process affinity mask.
- **Dynamic mode**: instant event-driven start/stop of workers, preemption of running jobs on role changes, 1 ms timer resolution while running, a staircase ramp phase (was a no-op loop), randomized cores for the 1-2 thread phases, and a single-core boost sweep phase. The phase name is shown in the GUI and CLI.
- **Golden values** now run every 8 jobs in core-cycle mode.
- **Logging**: topology and worker-to-CPU order, golden values, phase changes, a health/verification summary every minute, and RAM/I/O tester throughput.
- **Power readout** no longer blocks the watchdog at startup and cannot hang on a stuck helper process. The log now records every fresh sensor reading with one decimal, its time since run start and the job count; readings older than 15 s are no longer displayed.
- **Log header** names the compiler and build directory (e.g. `Compiler: MSVC ...`, `Build: x64-zig-v3`).
- **Pair placement diagnostic logging**: record whether compared job pairs ran across different physical cores or on SMT siblings on the same core, reported in the watchdog's periodic verification summary.
- **Scheduler role dispatch**: non-blocking fast check before mutex acquisition in `WaitForRole`, avoiding lock contention across worker threads while workload assignments remain stable.

### Changed

- **Benchmark jobs all have the same size now** (14,000 units, close to the old average). The score counts finished jobs, and the old shader-like mix of occasional 10-40x larger jobs made the score depend on which run seed a run got (modeled spread between runs about 1%; constant jobs: none from job sizes). Benchmark scores change once and are not comparable with earlier builds; dynamic mode keeps the realistic mix. Power measurements with `--power-window` use the same benchmark jobs (power effect not measured yet).
- **Scalar (Realistic) golden check covers the whole compiler model.** The periodic golden-value job of the realistic sim compiled only the two smallest shader sizes and never spilled registers; it now compiles every shader size class including a spilling shader. It runs every 512 jobs per worker in the benchmark (about 0.3% of the scored time; was every 64 jobs with a smaller job) and 4x less often than before in the other modes.
- **Result files carry a benchmark workload revision** (`workloadRev`, now 1) bound into the proof commitment; the result format version is 2. `--verify-result` refuses files from another revision or format; the leaderboard will accept only listed (version, build, revision) combinations. Any change that alters benchmark scores or job results bumps the revision, enforced by a self-test fingerprint.
- **Strict aliasing is now the default** (`-fno-strict-aliasing` removed): measured +1.9 W on the realistic sim at the same effective clock on a Ryzen 7 5700X (short A/B, 5 interleaved repeats, `--mode steady` all-compute; ledger P007c), with unchanged bit-identical results. Type-punning through unrelated pointer types is now UB — use `memcpy`.
- **Strict IEEE floating point** (`-ffast-math` removed) so results are bit-reproducible across call sites and cores.
- **Benchmark hashes** carry version 3.6. Scalar-sim (benchmark default) results stay comparable; AVX2/AVX-512/SSE2 jobs/s are not comparable with 3.5.x.
- **GUI**: the redundant "Close" button is now "Core Cycle"; the ISA buttons are renamed to AVX-512 / AVX2 / SSE2 (or NEON) / Scalar (Realistic).
- **Wizard**: added Core Cycle as option 4; Verify Hash moved to option 5.
- **Repository layout**: sources moved to `src/{core,workloads,engine,app,launcher}`, plus `resources/`, `docs/` (`cli-report.md` is now `docs/cli.md`), `scripts/` (`sweep_power.ps1`, `measure.ps1`) and a git-ignored `toolchains/` folder (the old root-level toolchain location still works). Tests run binaries in `bin/test-work/`, so logs no longer land in the repo root.
- **Experimental `-nounroll` builds** are no longer part of `python build.py` / release archives (`python build.py experimental`), and now only drop `-funroll-loops` (previously also `-fno-strict-aliasing`).
- **`SHADERSTRESS_EXTRA_DEFINES` builds** go to separate `<out>-tuning` folders and produce no archives.
- **Agent instructions synchronized with upstream `llm-prompt-templates`** (commits `dacc2f3`, `164ca91`, `5e03553`, `f302fab`): a sandbox/auto-approval rule (adapt the execution instead of skipping tests or weakening checks; the known Zig cache case is cited), a `## Shell and platform` section (identify the shell once per session, no fallback to PowerShell 5.1 when `pwsh` exists, never pass large or multi-line text through a command line), deep-module design guidance with the per-ISA kernel backends explicitly exempt, and a headless/non-disruptive rule for test and GUI runs. No source, workload or build behavior changed.
