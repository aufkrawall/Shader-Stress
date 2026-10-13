# Online Leaderboard and Verifiable Benchmark Results

Last verified: 2026-10-13 (Phase 1 in progress: proof primitives implemented and self-tested; nothing uploads yet). Stale-risk: high (feature under construction).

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
(`src/engine/Verification.cpp`). Both executions of a pair are separate
sequence numbers and separate leaves; every finished job counts once, exactly
as the score counts jobs.

1. **Challenge** (before the run): the server's token string `T`;
   run seed = `RunSeedFromChallenge(T)` (tagged SHA-256, low 64 bits).
2. **Commitment** (at the 180 s cut): `jobs` = sequence numbers handed out,
   `holes` = handed out but unfinished at the cut (ascending), Merkle root over
   leaves `0..jobs-1` (padded to a power of two with a tagged pad hash). The
   commitment digest binds format, run seed, workload, threads, jobs, holes, root.
3. **Randomness**: from the server *after* it stamped the commitment (one
   commitment per challenge), so samples cannot be ground. Offline result files
   use `LocalProofRandomness(commitment)`, which a client can grind: valid for
   self-checks only, never for the leaderboard.
4. **Openings**: `kProofSamples` = 256 positions (with repetition) from
   `ProofSampleIndices`; each opening = leaf + sibling path.
5. **Verification** (`VerifyWorkProof`): shape rules, sample positions match the
   randomness, path matches root, hole flag matches the declared hole list,
   finished leaves equal the recomputed job checksum.

Shape rules (`CheckProofShape`): `runSeed != 0`, `jobs > 0`,
`1 <= threads <= 4096`, `holes <= threads`, holes strictly ascending, `< jobs`,
and within the last `128 x threads` sequence numbers (an honest unfinished job
is one in flight at the cut; the window keeps a client from dropping a run's
most expensive jobs — max complexity 500k is ~36x the mean job).

Hash domains: every SHA-256 input starts with a distinct domain byte + 4-char
tag (leaf `SSPL`, node `SSPN`, pad `SSPP`, commitment `SSPC`, sample `SSPS`,
seed `SSRS`, local randomness `SSLR`).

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

## Score semantics (planned)

The GUI score remains the best 60 s minute (unchanged 180 s contract and SS3
hash). The online score is the provable one: finished jobs over the whole 180 s
cut divided by 180 (jobs/s), shown in the GUI as the online score.

## Planned phases

1. Client (no accounts): primitives (done), run seed from `--challenge`, job
   recorder + cut + commitment, average power, result file, `--verify-submission`,
   SS4 hash with power, user key pair.
2. Owner creates Cloudflare account, GitHub App, staging data repo; Worker,
   Actions validator, Pages leaderboard.
3. GUI opt-in at benchmark start (needed to fetch the challenge before the run),
   publish confirmation after the run, public repo.

## Diagnostics / failure modes

- `VerifyWorkProof` returns the first failure with the sample number and job.
- Self-tests: `src/app/SelfTestProof.cpp` (NIST SHA-256 vectors, tree openings,
  shape rules, tampering cases).

## Open questions / stale-risk

- Cross-architecture bit-exactness of scalar-sim (ARM64 vs x64) is unverified;
  the golden file only lists x64. Until verified, ARM64 results cannot be
  recomputed on an x64 verifier.
- Cloudflare free-plan state limits (D1 vs KV write quotas) to be re-checked
  when the Worker is written.
