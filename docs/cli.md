# CLI Report

## Overview

ShaderStress ships with one command-line interface across Windows, Linux, and macOS.
The CLI has two operating styles:

- Interactive wizard for manual terminal use
- Explicit non-interactive commands for scripting and repeatable runs

Windows ships one GUI executable plus a tiny `.com` launcher for the CLI path.

## Launch Behavior

### Windows

- `ShaderStress.exe` is the GUI executable. Start it from Explorer or a shortcut to open the GUI with no console flash.
- `ShaderStress.com` is the CLI launcher. Start it from `cmd.exe`, PowerShell, or Windows Terminal to use the interactive wizard or explicit CLI commands.
- `ShaderStress.exe` is not the supported CLI entry point on Windows. If it is launched with CLI arguments, it tells the user to switch to `ShaderStress.com`.

### Linux and macOS

- `./shaderstress` with no arguments opens the CLI wizard.
- If the wizard is needed but the process is not attached to a terminal, ShaderStress tries to spawn one unless `--force-no-spawn` is used.
- Explicit non-interactive commands such as `--help`, `--mode`, `--benchmark`, `--verify`, and `--repro` do not depend on the wizard.

## Supported Commands

| Command | Arguments | Interactive | Platforms | Notes |
| --- | --- | --- | --- | --- |
| `--wizard` | none | yes | Windows `.com` launcher, Linux, macOS | Forces the interactive CLI wizard. |
| `--mode` | `dynamic`, `steady`, `decompress`, `storage`, `ram`, `compile`, `benchmark`, `corecycle` | no | Windows `.com` launcher, Linux, macOS | Starts a run without prompting. `ram` and `compile` run only the RAM tester or only the compiler simulation, until stopped unless `--duration` is given. |
| `--benchmark` | none | no | Windows `.com` launcher, Linux, macOS | Shortcut for benchmark mode. |
| `--verify` | `<hash>` | no | Windows `.com` launcher, Linux, macOS | Validates and decodes a benchmark hash. |
| `--verify-result` | `<file>` | no | Windows `.com` launcher, Linux, macOS | Checks a benchmark result file's work proof and recomputes its sampled jobs (combine only with `--threads`, `--quiet`). Exits 4 if the proof fails. |
| `--repro` | `<seed> <complexity>` | no | Windows `.com` launcher, Linux, macOS | Runs one workload case twice on one thread, prints the checksum, exits 5 if the runs differ. Interrupted before both are complete, it compares nothing and exits 130. `--cpu <n>` runs it on logical CPU n (as named in the log; not on macOS). |
| `--self-test` | none | no | Windows `.com` launcher, Linux, macOS | Runs the built-in unit tests (a few seconds). |
| `--perf-stats` | none | no | Windows `.com` launcher, Linux, macOS | Single-thread cost and numeric health (energy drift, max value, non-finite count) of each kernel. |
| `--help` | none | no | Windows `.com` launcher, Linux, macOS | Prints CLI usage. |
| `--version` | none | no | Windows `.com` launcher, Linux, macOS | Prints the app version. |

## Run Options

| Option | Arguments | Applies To | Notes |
| --- | --- | --- | --- |
| `--isa` | `auto`, `avx512`, `avx2`, `scalar`, `scalar-sim`, `simd-mix` | run commands, `--repro`, wizard defaults | Benchmark mode defaults to `scalar-sim` when ISA is not specified. `simd-mix` (single precision + integer SIMD) needs AVX2 and has no benchmark. |
| `--duration` | `<seconds>` | non-benchmark runs | Stops the run after the specified duration. With `--mode storage` the time starts when the test files are written. |
| `--max-duration` | `<seconds>` | non-benchmark runs | CLI alias for `--duration`. If both are supplied they must match. |
| `--no-avx512` | none | run and repro commands | Prevents AVX-512 selection and fallback resolution. |
| `--no-avx2` | none | run and repro commands | Prevents AVX2 selection and fallback resolution. |
| `--quiet` | none | run and repro commands | Suppresses the live dashboard and startup banner. Final results still print. |
| `--threads` | `<n>` | run commands | Limits worker threads (1-4096). Workers are placed one per physical core first, fastest cores first. |
| `--phase` | `<n>` | `--mode dynamic` | Repeats only phase N (1-16, numbers as in the log), for example the one that found an error. |
| `--dwell` | `<seconds>` | `--mode corecycle` | Time per core in core-cycle mode (default 60). With `--isa auto` the time is split between the load types (from 10 s every core gets all of them per visit). |
| `--decomp-core` | `<n>` | `--mode decompress` | Runs one decoder on physical core rank N (1-based, in the topology's worker order). |
| `--decomp-seed` | `<n>` | `--mode decompress` | First corpus seed as an unsigned decimal integer. Use the corpus seed from the error log to replay the same data. |
| `--stop-on-error` | none | run commands | Ends the run at the first error (exit 5). The results show when and during which load it was found. If two cores disagree, the run goes on for up to 3 seconds until other runs of the job name the faulty one. |
| `--stop-on-whea` | none | run commands, Windows | Ends the run (exit 5) when Windows reports a CPU or memory error, corrected or not. PCIe errors do not count. If the event log cannot be read, the run does not start (exit 3). |
| `--no-ram` | none | run commands | Never activates the RAM tester. |
| `--no-io` | none | run commands | Never activates the storage tester (no temp file is written). |
| `--no-decompress` | none | run commands | Assigns compute work where decompression workers would run (pure FP load). With `--mode storage`: raw pattern reads only, no compressed blocks. |
| `--ram-mb` | `<MiB>` | run commands | RAM tester size (min 16; default 70% of available RAM, max 16 GiB; capped at 90% of available). Each tester needs 16 MiB: a small size uses fewer of them, and with `--mode ram` the other threads stay idle. |
| `--io-mb` | `<MiB>` | run commands | Storage tester file size (min 16, default 512). |
| `--io-depth` | `<n>` | runs with I/O enabled | Maximum queued I/O requests (1–64, default 16). A synchronous backend uses one slot. |
| `--io-readonly` | none | runs with I/O enabled | Skips rewrites after creating the storage test file. |
| `--force-no-spawn` | none | Linux and macOS | Disables terminal auto-spawn for wizard-style startup. |

## Wizard Behavior

The wizard is intentionally limited to interactive terminal sessions.

- Empty input in the wizard uses the displayed default.
- Closed stdin or non-terminal stdin does not silently choose defaults.
- The wizard can start `dynamic`, `steady`, `benchmark`, or `corecycle` runs (menu: 1 Dynamic, 2 Steady, 3 Benchmark, 4 Core Cycle, 5 Verify Hash).
- The wizard can also switch into hash verification.
- In benchmark mode the wizard prompts for ISA. The default is `scalar-sim` for comparable hashes, but you can choose another workload.

## Defaults and Safety Rules

- No-argument terminal launch enters the wizard.
- A no-argument graphical Windows launch opens the GUI, not a background stress run.
- Modifier-only invocations such as `--isa avx2` or `--no-avx512` are rejected unless paired with an explicit action like `--wizard`, `--mode`, `--duration`, `--benchmark`, `--verify`, or `--repro`.
- Unknown flags are rejected.
- Missing values for flags that require arguments are rejected.
- The normal scored benchmark is fixed to 180 seconds. If no ISA is specified,
  it defaults to `scalar-sim`. The explicit `--power-window` measurement option
  retains benchmark job sizes but caps the run at 23 seconds and emits no score/hash.
- `--verify` is mutually exclusive with run and wizard options.
- `--repro` is mutually exclusive with wizard, benchmark, duration, and run-tuning options (`--threads`, `--dwell`, `--no-ram`, `--no-io`, `--no-decompress`, `--ram-mb`, `--io-mb`).
- `--dwell` is only accepted with `--mode corecycle` (or the wizard).

## Output and Logging

- Decode-only runs default to 15 seconds and report fixed corpus checks and worker-seconds spent on corpus generation, staging, decode and verification. On Windows, the package-power average uses sensor samples that end at least two seconds into the run. Start the CLI as administrator for access to the sensor.
- Runtime logs are written to `ShaderStress.log` in the current working directory. A log that holds errors is kept as `ShaderStress-previous.log` at the next start (one file; the latest such log replaces it). A start while another instance runs a test in the same folder adds to `ShaderStress-second.log`, which is never emptied.
- Of many error lines of one kind (error source and logical CPU), the log lists the first 100 and then only every hundredth, thousandth and so on. All errors are counted. Stalled workers are always listed.
- `Coverage incomplete: ...` in the results means that the RAM or storage tester could not work, with the reason.
- While a run is active, `ShaderStress-running.txt` (512 bytes, same folder) records the current load, the time into the run and the error count (at least every 10 seconds). If it is still there at the next start, the last run was never stopped (freeze, restart, killed program): this is printed once, and the log of that run is kept as `ShaderStress-previous.log`. On Windows the notice includes the hardware errors that Windows logged since that run started.
- Interactive terminal sessions show a live ANSI dashboard unless `--quiet` is used.
- Non-interactive output remains plain text and ends with final summary lines.
- Benchmark runs print the final benchmark hash when available, the online score (all finished jobs over the scored window, jobs/s), the average CPU package power and efficiency (jobs/s per W; power needs admin rights and the sensor) and write `ShaderStress-result.json` (work proof for the planned online leaderboard; no user or host names) to the working directory. Power windows write no result file.
- `--verify` prints decoded hash contents (SS4: minute rates, online score, average power, efficiency, complete/challenge flags; legacy SS3 codes still decode) and returns a dedicated exit code if validation fails. Hash codes are obfuscated, not signed; the result file's proof is what verifies a run.
- Final results show the average CPU package power after a 2 s warm-up when the sensor is available (Windows, admin rights); the log also has it per Dynamic phase.
- On Windows, hardware errors that the system itself reported during the run (WHEA events, for example corrected machine checks) are listed as `Hardware errors reported by Windows (WHEA)`; details are in the log. They do not count as errors and only affect the exit code with `--stop-on-whea`.
- Final results list verified job pairs, jobs repeated on another core (single-core phases, and jobs whose two results differed), golden checks, decompression passes, verified RAM/I/O bytes, errors per source (CPU/RAM/I/O) and the logical CPUs blamed for CPU errors.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success, no errors detected |
| `1` | `--self-test` failed |
| `2` | Invalid arguments |
| `3` | Environment or setup error; also when RAM or storage was to be tested and nothing of it could be |
| `4` | Benchmark hash or result-file verification failed |
| `5` | Hardware errors detected (CPU, RAM or I/O verification failed, a worker stopped making progress, or `--repro` re-run differed) |
| `6` | Windows: the program crashed; the report is in `Crash_*` (other systems: 128 + signal number) |
| `130` | Interrupted by Ctrl+C or termination signal without errors until then (with errors: `5`) |

## Examples

### Interactive wizard

```text
ShaderStress.com
./shaderstress
ShaderStress.com --wizard
```

### Timed steady run

```text
ShaderStress.com --mode steady --isa avx2 --duration 60
./shaderstress --mode steady --isa avx2 --duration 60
```

### Fixed benchmark

```text
ShaderStress.com --benchmark
./shaderstress --benchmark
```

Benchmark-only options: `--challenge <token>` derives the run's jobs from a
leaderboard challenge (1-512 printable ASCII characters); `--bench-window <sec>`
scores only 1-180 s for testing (the result is marked incomplete and is never
leaderboard-eligible). Check a result file:

```text
ShaderStress.com --verify-result ShaderStress-result.json --threads 4
```

For power comparisons matching the GUI benchmark, use only compiler-sim/compute
workers: choose the ISA explicitly, use all logical CPUs, and disable decompression,
RAM and I/O. On the 16-thread reference machine:

```text
ShaderStress.com --mode benchmark --power-window 23 --isa avx2 --threads 16 --no-decompress --no-ram --no-io
```

Manual measurements use `python scripts/power_measure.py --isas avx2` (Windows;
self-elevates for sensors). It defaults to five repeats of an 8-second warm-up
plus 15-second measurement window, using the GUI benchmark's job-size distribution.
Each run is capped at 23 seconds; five A/B pairs take roughly five minutes.
There is no batch/load budget — the per-run 8+15 s bound is the only timing
rule. The normal benchmark
still runs for 180 seconds; `--power-window` produces no benchmark score/hash,
requires benchmark mode and cannot be combined with `--duration`, wizard or
diagnostic commands. Steady-mode readings use a different job-size distribution
and do not establish power for the GUI benchmark workload.
See [the power runbook](../llm-wiki/power-optimization.md) for comparisons and evidence.

### Quiet batch run

```text
ShaderStress.com --mode dynamic --duration 30 --quiet
./shaderstress --mode dynamic --duration 30 --quiet
```

### Hash verification

```text
ShaderStress.com --verify SS4-XXXXXXXXXXXXXXXXXXXXXX
./shaderstress --verify SS4-XXXXXXXXXXXXXXXXXXXXXX
```

### Per-core stability (core cycling)

```text
ShaderStress.com --mode corecycle --isa scalar --dwell 120
./shaderstress --mode corecycle --dwell 60
```

### Pure FP load on all threads

```text
ShaderStress.com --mode steady --no-ram --no-io --no-decompress --duration 600
```

### Reproduction run

```text
ShaderStress.com --repro 12345 1000 --isa scalar
./shaderstress --repro 12345 1000 --isa scalar
```

## Build and Release Notes

- `build.py` packages `ShaderStress.exe` for the GUI and `ShaderStress.com` as the Windows CLI launcher.
- The build script reads version metadata from `VERSION`.
- Release archives are written to `dist/`.
- `dist/SHA256SUMS.txt` contains SHA-256 checksums for every generated archive.
