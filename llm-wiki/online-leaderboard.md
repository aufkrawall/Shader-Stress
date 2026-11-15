# Online Leaderboard and Verifiable Benchmark Results

Last verified: 2026-10-13 (Phase 1 in progress: proof primitives, job recorder and result file implemented and tested; nothing uploads yet). Stale-risk: high (feature under construction).

## Summary

Goal (user, 2026-10-13): share **scalar-sim (realistic V5) benchmark** results
online, free of cost, without users needing any account, with score, power
draw and efficiency (score/W), sortable, unique user names, and tamper
resistance "close to 3DMark". Only scalar-sim is eligible: the synthetic ISAs
are tuned for power draw, not for CPU performance comparisons.

Chosen architecture (user-approved):

```
ShaderStress --HTTPS--> Cloudflare Worker (free plan; owner's account only)
                         - issues challenge tokens (HMAC, server time), stateless
                         - stamps the end-of-run commitment, returns sample randomness
                         - one commitment per challenge (needs small state, e.g. D1)
                       --> GitHub repo "results" (GitHub App token = Worker secret)
                           Actions: recompute sampled jobs with the official binary,
                           plausibility checks, append to data, regenerate site
                       --> GitHub Pages: static leaderboard (sort by score / W / score per W)
```

Nothing in the public client is secret. Secrets exist only server-side: the
Worker's challenge HMAC key and the GitHub App private key. An embedded client
key would be extractable from an open-source binary, so the design never
relies on one.

## Work proof protocol (src/engine/WorkProof.*)

Benchmark jobs are fully determined by `(run seed, sequence number)`:
`pairId = seq >> 1`, `SeedForPair`, `ComplexityForPair(..., MODE_BENCHMARK)`
= `BENCH_JOB_COMPLEXITY` 14000 for every job since 2026-11-15 (heavy-tailed
before; the arithmetic model in `SelfTestBench.cpp` gives ~1% seed-to-seed
score spread for the old mix, 0 for constant jobs)
(`src/engine/Verification.cpp`). Both executions of a pair are separate
sequence numbers and separate leaves; every finished job counts once, exactly
as the score counts jobs.

1. **Challenge** (before the run): the server's token string `T`;
   run seed = `RunSeedFromChallenge(T)` (tagged SHA-256, low 64 bits).
2. **Commitment** (at the 180 s cut): `jobs` = sequence numbers handed out,
   `holes` = handed out but unfinished at the cut (ascending), Merkle root over
   leaves `0..jobs-1` (padded to a power of two with a tagged pad hash). The
   commitment digest binds format (`kProofFormat` 2), run seed, workload,
   workload revision, threads, jobs, holes, root.
3. **Randomness**: from the server *after* it stamped the commitment (one
   commitment per challenge), so samples cannot be ground. Offline result files
   use `LocalProofRandomness(commitment)`, which a client can grind: valid for
   self-checks only, never for the leaderboard.
4. **Openings**: `kProofSamples` = 256 positions (with repetition) from
   `ProofSampleIndices`; each opening = leaf + sibling path.
5. **Verification** (`VerifyWorkProof`): shape rules, sample positions match the
   randomness, path matches root, hole flag matches the declared hole list,
   finished leaves equal the recomputed job checksum.

Shape rules (`CheckProofShape`): `runSeed != 0`, `workloadRev != 0`, `jobs > 0`,
`1 <= threads <= 4096`, `holes <= threads`, holes strictly ascending, `< jobs`,
and within the last `128 x threads` sequence numbers (an honest unfinished job
is one in flight at the cut; the window keeps a client from dropping a run's
most expensive jobs; with constant job sizes it mainly bounds stale holes).

Hash domains: every SHA-256 input starts with a distinct domain byte + 4-char
tag (leaf `SSPL`, node `SSPN`, pad `SSPP`, commitment `SSPC`, sample `SSPS`,
seed `SSRS`, local randomness `SSLR`).

## Benchmark integration (src/engine/BenchProof.*)

- Run seed: `ResetVerification` takes a pending challenge (`SetBenchChallenge`,
  CLI `--challenge`) once, else the clock seed; logs `Job stream: run seed 0x..`
  `(from benchmark challenge)` and resets the recorder.
- Recording: `RunComputeJob` calls `ProofRecord(spec.run, type, seq, result)` for
  every counted job in benchmark mode (one uncontended lock per job of tens of
  ms; stragglers of an old run and jobs after the cut are ignored; a workload
  change marks the proof unusable).
- Window (since 2026-11-15): `StartModeWork` calls `BeginBenchWindow(180 or the
  --bench-window seconds)` right before the jobs start (not for power windows):
  a steady-clock deadline plus a generation number in the job stream
  (`JobStream`, `src/engine/Verification.*`) and the recorder (`BenchRecorder`).
  A take reads the clock under the stream lock, so start times rise with
  sequence numbers; the first take at or after the deadline (or the cut, if
  none) fixes `jobs` = sequence numbers started before the deadline. A job
  counts only if its finish time (read under the recorder lock) is before the
  deadline; it is bucketed into its finish minute, minute rate =
  `BenchMinuteRate` = round(jobs / 60). Before, the cut happened at the first
  250 ms poll after 180 whole seconds and counted every job finished until then.
- Cut: the watchdog cuts each window generation once when `View().closed`
  (`FinishBenchmark` for 180 s, else incomplete). `FinishBenchProof` takes
  `CloseWindow(gen)` + `Cut(gen, jobs)`; started-but-unfinished jobs are holes
  (at most one per worker). A window restarted in between (GUI) writes nothing
  (`Proof: window N was restarted ...`). A counted/committed mismatch logs
  `Proof WARNING` (stream bug). A max-duration stop waits for a pending cut.
  GUI ISA change during a running benchmark restarts it (`ResetRunState` +
  `StartModeWork`).
- Power: the watchdog adds every reading whose tick lies inside the window
  (`BenchWindowView::startTick` + seconds; `BenchPowerStats`, admin + PawnIO
  only); average W, effective MHz, max temperature, average Vcore.
- Online score = completed jobs / window seconds (180 for a complete run).
  Efficiency = online score / average W (jobs/s per W = jobs per joule).
- Output: `ShaderStress-result.json` in the working directory (format
  `shaderstress-result` v2 (`formatVersion` = `kProofFormat`; v1 had no
  workload revision); app version/build/os/arch/simModel, CPU brand and
  thread counts, benchmark minutes/jobs/online score/errors/hash, power,
  proof: challenge, runSeed, workload, threads, jobs, holes, root, commitment,
  problem, randomness {source, value}, 256 openings {seq, done, result, path}),
  ~170 KB. No user/host names. Log line `Proof: N jobs (M issued, H unfinished)`
  `over S s = X jobs/s | power ... | commitment <16 hex> | proof OK|UNUSABLE: why`.
- Power windows (`RunOptions::powerWindow`) never write a result.
- `scripts/result_proof.py`: independent Python reference of every check except
  job recomputation (commitment, challenge -> seed, shape, sample positions,
  Merkle paths, holes) plus a tree builder (`build_tree`, `open_path`). Tests
  cross-check it against C++-written files and use it to forge self-consistent
  files with fabricated results.
- `--verify-result <file>` (`src/app/CliResult.cpp`): parses the file, checks
  commitment digest, benchmark.jobs vs proof, local randomness derivation, sim
  model (`BenchSimModel()`), CPU support for the workload, then recomputes the
  distinct finished sampled jobs on `--threads` threads (default 1) and runs
  `VerifyWorkProof`. Prints `=== PROOF OK ===` + eligibility reasons, or
  `=== RESULT INVALID ===` + reason (exit 4). Log: `Verify result: proof OK (N`
  `jobs recomputed)`. Randomness sources other than `local` are refused until the
  server receipt check exists (Phase 2).

## Threat model (what the proof does and does not establish)

- Established: the claimed number of jobs of *this* challenge's run was really
  computed (10% fabricated -> caught with probability 1-(0.9)^256; 2% -> 99.4%),
  and only after the challenge was issued.
- Time: planned — the server measures challenge-issue to commitment time; the
  score uses `jobs / max(180, serverElapsed - allowance)` (allowance a few s), so
  extra compute time gains at most allowance/180.
- Not established: *which* hardware computed it (a faster machine or several
  machines can claim a slower CPU name) -> per-CPU-model plausibility, verified
  badge after independent confirmations, moderation.
- Not established: power. Watts come from `PowerReader.exe` (LHM, admin) and
  can be faked by replacing that process -> statistical plausibility only
  (watts vs score/clock per CPU model); the leaderboard labels power as
  sensor-reported.

## Score semantics

The GUI score remains the best 60 s minute (unchanged 180 s contract and SS3
hash). The online score is the provable one: finished jobs over the whole 180 s
cut divided by 180 (jobs/s), shown in the GUI as the online score.

## Benchmark workload revision (since 2026-11-15)

`kBenchWorkloadRev` (`src/engine/BenchProof.h`, now 1) names the benchmark
workload: job sizes, job stream, golden input/interval, window, the sim's
corpus/passes/code paths. It is in the result file (`proof.workloadRev`), the
commitment digest and the `Proof:` log line; `--verify-result` refuses another
revision before recomputing. Bump it on any score- or result-changing change.
`TestBenchWorkloadRevision` (`SelfTestBench.cpp`) folds the V5 goldens
((42, 1000), the scalar-sim golden job, the corpus golden), job sizes, golden
input/interval and window length into a fingerprint pinned per revision in an
append-only table (`kRevHistory`); a change without a bump fails `--self-test`.
Server rule (Phase 2): accept only listed (app version, build label, workload
revision) triples, each mapped to the official binary that recomputes it.
History: 1 = constant 14,000-unit jobs, exact window, scalar-sim golden job.

## Hash codes (src/core/BenchHash.cpp)

SS4 = `SS4-` + 22 Base62 chars of 128 bits: hi = SS3 header + minute rates
`[Major:4][Minor:4][OS:2][Arch:1][CPU:5][R0:16][R1:16][R2:16]`; lo =
`[Score:22 (0.01 jobs/s)][Watts:13 (0.1 W, 0 = n/a)][Complete:1][Challenge:1]`
`[Check:27]`, check = SHA-256("SS4H", hi, lo without check) low 27 bits; three
Feistel rounds of `Mix64` obfuscate it. Minute hashes during the run carry
score/power 0; the final one is set by `FinishBenchProof`. Legacy SS3 still
decodes (self-test vector `SS3-N3SPo3OHZ3cRH9RF`). Not signed: anyone can mint
a code; it is for sharing, the result file is the proof.

## User names (user requirement 2026-10-13)

The leaderboard name is a free display name the user types when publishing;
never the OS account name. Planned: a key pair generated locally on first
publish (Windows CNG ECDSA P-256, DPAPI-protected under `%APPDATA%`) binds the
name first-come; later submissions are signed with it. Result files never
contain user/host names (smoke test `_leaks_identity`).

## Planned phases

1. Client (no accounts): primitives, run seed from `--challenge`, job recorder +
   cut + commitment, average power, result file, `--verify-result`, SS4 hash
   (done). User key pair moved to Phase 2 (what is signed
   depends on the upload message format).
2. Owner creates Cloudflare account, GitHub App, staging data repo; Worker,
   Actions validator, Pages leaderboard.
3. GUI opt-in at benchmark start (needed to fetch the challenge before the run),
   publish confirmation after the run, public repo.

## Diagnostics / failure modes

- `VerifyWorkProof` returns the first failure with the sample number and job.
- Self-tests: `src/app/SelfTestProof.cpp` (NIST SHA-256 vectors, tree openings,
  shape rules, tampering cases, JSON reader/writer); `src/app/SelfTestBench.cpp`
  (window with a fake clock: 1 ns before/at the deadline, minute buckets and
  rounding, stale generations, a simulated two-worker run cut 0 / 0.25 / 30 s
  late gives the same jobs, holes and score).
- Smoke (`tests/run_tests.py --stress`): 2 s / 2-thread `--bench-window` run with
  a challenge; result fields, Python cross-check, six tampering cases; power
  window writes no result. CLI contract tests for both new options.
- Measured 2026-10-13 (5700X, 2 threads, 3 s): 307 jobs, 2 unfinished, 168
  distinct jobs among the 256 samples, file 174 KB.

## Open questions / stale-risk

- Cross-architecture bit-exactness of scalar-sim (ARM64 vs x64) is unverified;
  the golden file only lists x64. Until verified, ARM64 results cannot be
  recomputed on an x64 verifier.
- Cloudflare free-plan state limits (D1 vs KV write quotas) to be re-checked
  when the Worker is written.
