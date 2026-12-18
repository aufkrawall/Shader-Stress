# Power / Heat Design ("opt-audit")

Last verified: 2026-10-14 (V5 M7 spilling section; rest 2026-10-06). Stale-risk: medium (P058 128-bit far stream + P045 wide far pair adopted — see [power-ledger.md](power-ledger.md); scalar/avx2 targets in band, realistic target unmet inside the pinned sim source; AVX2 run variability unresolved; codegen verified by disassembly).
History before 3.6.0: [log/archive/opt-audit-2026-05-to-06.md](log/archive/opt-audit-2026-05-to-06.md) — its power comparisons are confounded (kernels ran on `inf`).

2026-10-04 protocol correction: older short/steady-mode power deltas and compiler
rankings below are historical screening, unverified for the GUI benchmark job mix.
P011's completed 180 s runs remain benchmark evidence, but new measurements must
use only compiler-sim/compute workers, benchmark job sizes and bounded 8+15 s
windows (`--power-window 23`), with no auxiliary work or longer runs. See the
[ledger protocol audit](power-ledger.md#2026-10-04-protocol-audit-compiler-sim-threads--benchmark-job-mix-only).

## Summary

Goal: maximum sustained package power and broad execution-unit coverage on Zen 2-5,
Intel P/E cores and ARM64, while every result stays verifiable. Principles:

1. **Live data.** Dynamic power depends on switching activity. FP operands must keep
   full-entropy mantissas; constants, zeros, `inf`/NaN or denormals collapse power and
   mask errors. Kernels are unitary (norm-preserving) so values neither grow nor decay.
2. **Saturate the FMA pipes** with full-width vectors while also streaming loads/stores
   through a buffer larger than L1 (L2/L3 traffic), and run an independent integer
   multiply/rotate/divide network on the GPR side (free on Zen: separate schedulers).
3. **No serializing bottlenecks** (long dependent IDIV chains, latency-bound GPR chains).
4. **Sharp transients** in dynamic mode (instant start/stop, preemption, 1 ms timer).
5. **Maximize the rate of *new* L2/L3 lines, not accessed bytes.** Corrected
   2026-10-06 (P055–P058, 5700X, benchmark windows): the kernels run ~105–116
   instructions/block at ~3.6 IPC per core (dispatch / L1 load-store bound;
   removing the FP work or the divide barely shortens a block, software
   prefetch does nothing). Extra L1-hitting load/store traffic (re-swapping the
   previous block's lines) loses power monotonically (P055: −3.7 to −11.6 W);
   execution-pipe fill at constant traffic loses too (P044 −5.1 W, P046
   −4.2 W). What wins is a contiguous stream of first-touch lines at low
   instruction cost per line (P045 +3.2 W avx2; P056/P058 +2.9..3.4 W scalar,
   lower effective clock). Skipping lines in that stream is neutral (P057).
   The earlier "0.5 W per % accessed bytes/s" calibration does not hold for
   L1 traffic. The realistic sim is mispredict/AGU-bound (bitvector loop
   5 loads + 2 stores/word, one indirect jump per op) and does not respond to
   the analogous codegen changes (P048/P050: ±2 W).

## Synthetic kernel (src/workloads/SynthKernel.inc)

- Buffer `SYNTH_BUF_KIB` (512) per thread, AoSoA complex vectors (re[W], im[W]).
- Pass = radix-4 blocks {j, j+s, j+2s, j+3s}, stride s cycles 1/4/16/64. Each block:
  8 loads, `SYNTH_ROUNDS` (1) x 4 butterflies (10 FP ops each: 4 MUL + 2 FMA on
  FP0/FP1 pipes, plus 2 ADD + 2 SUB on dedicated FP2/FP3 pipes; 40 FP ops total
  per block), 8 stores, plus 4 IMUL/rotate/xor chains, 3 adds and one 64-bit DIV.
- **Far-swap streaming fill (P045, 2026-10-06):** each block also swaps
  real/imag halves of vectors half a buffer away — a second data cursor
  streaming through the L2/L3 side at zero ALU cost. Wide kernels (AVX2,
  AVX-512, generic `SK_W != 2`) swap the pair `(j ^ kVecs/2, ^1)`: +3.2 ±1.6 W
  avx2. Benchmark score −25% (more data per job unit).
- **128-bit far stream (P056/P058, 2026-10-06):** `SK_W == 2` kernels (SSE2,
  NEON) swap the 4-vector group `SynthFarGroup4(j)` = `((4j) mod kVecs)` in the
  opposite half: the cursor advances four vectors per block, so every block
  brings two new contiguous 64 B lines instead of swapping the previous
  block's pair back. Single base pointer + constant offsets (116 loop
  instructions in the Zig v3 build). Measured +3.4 ±0.9, +2.9 ±0.5 and (final
  form) +3.0 ±2.1 W scalar, ~139.5 W, effective clock −15..−22 MHz; scalar
  jobs/s −13% (337 → 293). AVX2's analogous stream was not better (−0.8
  ±0.6 W), so its kernel is byte-identical to P045. Goldens: scalar
  `0x93b76b8c19837de7` (deliberate), avx2/sim unchanged.
- Butterfly (x, y) -> (k x + w y, w y - k x), w = e^i/sqrt2, conj(w) in stage 2.
  `k x` is multiplied once on FP0/FP1 and combined with `w y` via explicit `SK_ADD`/`SK_SUB`
  on dedicated FADD pipes (FP2/FP3 on Zen 3). This enables both pipe groups;
  instruction counts alone do not establish their utilization. Package power
  effect on the previous two-round kernel: +4.4 W AVX2 on Ryzen 7 5700X (P004).
- Budget: `complexity * SYNTH_BLOCKS_<ISA>` blocks, rounded up to whole passes.
- SSE2 path uses separate mul/add (no FMA; 48 FP instructions per round versus
  40 with FMA); NEON/AVX2/AVX-512 use
  explicit SIMD with separated ADD/SUB and FMA/MUL.
- P011 single-thread screening (`--perf-stats`, Ryzen 7 5700X): scalar 4760 and
  AVX2 4603 TSC cycles/complexity; finite, bounded, energy drift < 1e-14.
  Benchmark package power: scalar 131.3 W, AVX2 139.4 W, realistic 106.8 W
  in the same LLVM v3 binary. See the ledger for paired deltas and variability.

## Other workloads

- Realistic compiler sim (pinned): branchy integer, hash/tree/bit-vector; benchmark default.
  Its package power (~108–112 W, 5700X) matches the user's real driver shader
  compiles on all threads (108–115 W, user report 2026-10-06), but its shape
  does not: ~1 KB hot loop, AGU-bound dense bitvector loop (~65% of
  instructions), uniformly random opcodes (one mispredicted indirect jump per op).
- **Realistic V5 (default `scalar-sim` since 2026-10-07,
  `src/workloads/WorkloadRealisticV5*.cpp`, replaced V4):** DXIL-style shader-compiler model. Shared corpus of 72
  LLVM-bitstream shaders (abbreviations, VBR, relative ids, constants /
  function / symbol-table blocks; 512–16384 values, geometric size mix),
  each compiled per pipeline variant (8 specialization constants). Phases:
  bitstream reader + IR build (128-byte nodes with co-allocated doubly linked
  operand uses, per-block instruction lists, parent/type/name), 24 early +
  24 late generated lowering passes (filtered list walks, in-place
  rewrites), opt loop (worklist combine with 256 generated handlers and
  trivially-dead erasure, dead CF, CHK dominators, scoped EarlyCSE) until no
  progress, DCE, divergence analysis, gather_info, dense-bitset liveness,
  windowed list scheduling (ACO-style window 24), linear scan (63 regs),
  256 per-opcode encoders, binary hash. Diagnostic runs validate the IR
  (`ValidateIr`, nir_validate-style). Stats (`--perf-stats`): dead ~22%,
  CSE ~1.2%, lowered ~23%, uniform ~7.6%, spills ~0.1%, live-in avg 47.
  Power levers found (P062–P064): real-sized IR nodes and many streaming
  passes (new L2/L3 lines per unit of work); pointer-heavy schedule /
  regalloc work is least power-dense. P065: **118.0 W vs V3 110.0 W**
  (+7.9 ±0.9 W); jobs/s ~0.4× V3 (7/4 values per unit, all shader classes
  fit benchmark jobs). Since 2026-10-07 every build runs it as `scalar-sim`;
  only the `x64-zig-v3-simv3` comparison build (`-DSHADERSTRESS_REALISTIC_V3`)
  runs the pinned V3 (self-test `scalar-sim dispatches to the configured
  realistic sim`). All builds self-test V5 (P065 golden
  `0x880cc0edc3288ba2`, identical on Zig/LLVM/MSVC/x64 baseline).
  Probe knobs (never in shipped builds): `SIMV5_PROBE_PHASE`/`_REPEAT`,
  `SIMV5_LOWER_PASSES`, `SIMV5_VALIDATE_TRACE`.
  **Update 2026-10-07 (P066, realism milestone 1; supersedes the details
  above where they differ):** real DXIL op table (`WorkloadRealisticV5Ops.h`),
  typed corpus of 4096 unique pixel/compute shaders without dead code
  (generator `WorkloadRealisticV5Corpus.cpp`, encoder + shared storage
  `WorkloadRealisticV5Encode.cpp`, program types `WorkloadRealisticV5Gen.h`)
  (generator joins open expression trees instead of dropping values; branch
  conditions never derive from constants only, so only pipeline-state bits
  fold branches), exact folding + known bits (`WorkloadRealisticV5Fold.cpp`),
  real lowering passes instead of the 48 generated filler passes, node slot
  reuse (free list) and DenseMap constant uniquing. Invariant: constants are
  owned by the uniquing map and are never erased (DCE once freed them →
  slot handed out twice; `ValidateIr` now checks the map). Golden
  `0x3b44fe5e0fa74778` (Zig/LLVM/MSVC identical). 114.3 W (−2.8 W vs P065).
  Self-test prints `[INFO] realistic V5 statistics` lines; the corpus test
  requires < 0.1% unused generated values. Trace knobs:
  `SIMV5_VALIDATE_TRACE` (decode/generator/validator findings, `unused:`
  values), `SIMV5_DEAD_TRACE` (`deadop alg|dce|cf <op>` per erased node;
  histogram with `sort | uniq -c`). Trace builds go to `bin/<target>-tuning`.
  **M2 (P067, 111.5 W):** machine back end — `WorkloadRealisticV5Mach.h`
  (GFX9-like op table with formats/encodings, 64-byte `MInst`, temporaries,
  per-thread reused `Mach` buffers), `..Isel.cpp` (selection, operand
  legalization, per-block descriptor rematerialization, split critical edges
  into phi blocks), `..Ra.cpp` (machine liveness, linear scan, parallel
  copies), `..Asm.cpp` (s_waitcnt dataflow, encoders, hand-built machine
  self-test). Invariants: never hold a reference into `Mach` vectors or call
  two code-emitting helpers (`Val`/`V`/`S`/`Mask`) in one argument list
  (MSVC evaluates right to left); every thread runs `SetFpuFlushMode()`
  (folding results depend on FTZ/DAZ). Self-tests: machine encodings/waitcnt,
  fresh-thread large compile vs warm thread, machine statistics bounds,
  golden `0x6fb7f76a8ceefd6c`. Trace knob `SIMV5_HISTORY_TRACE`: per-stage IR
  hashes and per-compile machine summaries (find history-dependent passes).
  **M3 (P068, 111.9 W):** `..Loop.cpp` (natural loops, LICM, full unroll of
  single-block counted loops, inside the opt loop; dominators rebuilt after
  the loop; values leaving the loop, exit-block phis included, take the last
  iteration's copies: fixed 2026-10-08, `RunRealisticCompilerSimV5LoopTest`,
  V5 golden unchanged), `..IselCf.cpp` (post-dominators, exec-mask lowering: saveexec /
  execz / flip blocks / restore, divergent loop masks; machine blocks carry
  linear `pred`/`succ` and logical `lpred` for phis), `..Mopt.cpp` (ssa_info
  labels, inline constants, modifiers, bool round trips, lshl_add / add3 /
  mad combines, DCE, v_mac via allocation hint). Invariant: machine operand
  slots are positional (`nops` = last present slot + 1; loops skip kONone).
  **M4 (P069, 110.0 W):** `..Alloc.*` (thread heap, StringMap, DenseMap32,
  SHA-1), `InstrList` (heap-allocated machine instructions; rebuild passes
  `take` pointers), StringMap symbol table, DenseMap descriptor caches,
  machine value numbering (Mopt), per-thread pipeline-cache index (verify
  only). Invariants: `Heap()` must be constructed before any thread_local
  owner that frees into it (State() calls it first); nothing may depend on
  addresses. Self-test: heap/StringMap/DenseMap/SHA-1 vectors; golden
  `0xebb78b423639807d`.
  **M5 (P071, power pending the user's manual test):** ACO-style back-end
  memory and scheduling. (1) `MonotonicBuffer` (`..Alloc.*`, ACO's
  instruction_buffer): `Mach::pool` owns all machine instructions of a
  compile in creation order; `BeginCompile()` releases it before isel (the
  only release point; `InstrList::clear` no longer frees). Replaces M4's
  per-instruction thread-heap objects (LIFO free lists scattered them; P069
  suspected latency stalls). (2) `..Sched.cpp`: `ComputeRegisterDemand`
  (liveness + backward per-instruction SGPR/VGPR demand, GFX9 occupancy
  `WavesFor`) and `ScheduleMachine` (SMEM / VMEM loads hoisted up their
  block; stop at operand defs, stores / exports / branches, same-kind loads,
  exec writes for VMEM, window / move budgets 350-35w / 1024-64w /
  64-4w / 256-16w with w clamped to 4..8, and the occupancy limit with
  8-register headroom; defs renumbered). Phase `msched`; `AllocateRegisters`
  reuses that liveness (intra-block moves keep block live sets). Effects
  (self-test corpus): waitcnts −17%, spills +2% (allocator intervals are
  coarser than demand), avg move 14 instructions, `--perf-stats` 6135
  cycles/complexity (M4 5815; msched 6.4%). Self-test: scheduler unit test
  (`RunRealisticCompilerSimV5SchedTest`), monotonic-buffer vectors, stats
  (`heap < minsts/4` guards against scattered instructions); golden
  `0xe595f2d2a7ac91f4` (Zig/LLVM/MSVC, x64 and v3).
  **M6 code footprint (P072, power pending the user's manual test):**
  `..Replica.h`: the hot per-opcode / per-node workers are templates on a
  replica index R (kReplicas = 8, `-DSIMV5_CODE_REPLICAS=1` compact):
  `Visit<Op,R>` (+ `ComputeFactsOf<R>`), `Encode<Op,R>`,
  `Isel::SelectNodeIn<R>`, `Optimizer::Forward<R>`, `Waitcnt::BlockIn<R>`;
  dispatch tables pick R from the block index (`ReplicaOf`). Same logic,
  different addresses: golden unchanged. `SIMV5_REPLICA_TAG(R)` (empty asm
  with R in a register) keeps identical-code folding from merging copies;
  MSVC `/opt:icf` may still fold its build. Rejected: `flatten` on per-block
  lambdas (clang does not inline the lambdas' cross-TU callees: replicas
  were 0.1-0.6 KiB). Effect: V5 text 235 -> 722 KiB (Linux x64 symbols),
  exe +0.59 MB, `--perf-stats` +7-9% cycles/complexity on the 5700X
  (front-end misses, as in real compilers). Larger footprints: raise
  kReplicas (16 ~ 1.3 MB).
  **M7 spilling (P073, 2026-10-14, power not measured):** before, a full
  register file only marked the temporary `kPhysSpill` and `Code()` encoded
  s0 / v0 (no spill code). Now `AllocateRegisters` (`..Ra.cpp`) runs rounds:
  `ScanRegisters` spills the live temporary of the class with the lowest
  spill weight (uses / interval length, LLVM-like; first version picked the
  latest end: 13.4k reloads on the corpus vs 2.3k), `RewriteSpills`
  (`..Spill.cpp`) stores after the definition (phi defs after the phis,
  shader inputs after the scratch descriptor) and reloads into a new
  `kSpillReload` temporary before every use (phi operands before the
  predecessor's terminator), `MachineLiveness`, next round (<= 6; spill
  code is never spilled again). VGPRs: `buffer_store/load_dword` with a
  scratch descriptor `s_load_dwordx4` from s[0:1] after the inputs, 12-bit
  byte offsets; SGPRs: `v_writelane/v_readlane_b32` on linear VGPRs
  (`p_start_linear_vgpr`, interval forced to the program end). Slots shared
  by interval scan in original positions (`MInst::pad`, strict `<`).
  `FinishSpills` patches offsets / lanes; header word 0 bits 20+ = scratch
  dwords. Invariants: spill code carries the spilled temp in `MInst::aux`;
  temporaries with `spill != kSpillNone` are never victims; `MTemp::def` is
  the first definition (reloads of wide temps define several dwords).
  Diagnostics: `ValidateSpills` (diag runs: slot contents over the linear
  CFG, every reload checked; a slot-sharing mutation gave 2042 errors),
  `ValidateMachine` after allocation, stats `spill=` in self-test lines and
  a `spills:` line in `--perf-stats`, trace knob `SIMV5_SPILL_TRACE`.
  Self-tests: `RunRealisticCompilerSimV5SpillTest` (hand-built pressure
  above both files: spill code, slot reuse, simulated register / scratch /
  lane contents, encodings 0xD28A / 0xD289 / MUBUF), corpus checks
  (`spillErrors/spillFailures/spillOffsetOverflow == 0`), corpus golden.
  Limits: the validator checks slots only (not register contents across
  control flow; VGPR lanes under exec masks are not modeled). Open question
  (unverified, from reading the allocator): phi copies are emitted at the
  predecessor's terminator while phi definitions start in the successor,
  so a copy may target a register still read in the terminator range
  (pre-existing; spill reloads for terminator operands sit after the copies).
- Decompression (LZH since 2026-11-15): canonical Huffman for literals and tokens (11-bit
  limit, 4 interleaved streams, 2048-entry table, 8-byte refill then 5 symbols per stream),
  decoded before the LZ stage; LZ with 24-bit offsets into earlier 256 KiB chunks of a
  4 MiB per-thread dataset (wild copies, overlapping short matches) + per-64-byte DIV in
  the verification hash. Profiles text / records / float bits / noise rotate by seed;
  regenerated every 4 jobs; input alignment rotates per pass, output per chunk cycle.
  Targets the failure class of game-asset decompression crashes on degraded/unstable
  cores. 5700X 3 s smoke (stream slot, 2 threads): ~0.35 ms per chunk decode + hash
  (~2,800 passes/s; old LZ4-style pass over 256 KiB ~0.2 ms), I/O 5.0-5.9 GiB vs
  5.9-6.9 GiB before. The first, byte-wise refill took ~2 ms per chunk and cut I/O
  to ~1 GiB. Seed 0x5EED: 4 MiB -> ~2.5 MiB, ~11k far matches.
  Power: not measured (no decompression in the power-window job mix; ledger P076).
  Stage split (2026-12-17, one 5700X core): decode 89%, rebuild 6% (12.8 ms compression +
  2.2 ms generation per dataset), hash 3%, staging 2%. Decode of a chunk is ~119 us Huffman +
  ~142 us LZ (records 417 us, floats 257, text/noise ~185). The DIV in `HashBytes` costs
  1.8 us of ~270 us per pass. A faster decoder must therefore speed up Huffman and LZ.
  Copy stage (2026-12-17, P081, after the split above): `CopyWide` moves literals and matches
  in 16-byte steps, at least one, so runs up to 16 bytes have no length-dependent branch or
  library call. Mean per chunk, release flags, one 5700X core: LZ stage LLVM v3 131 -> 54 us,
  Zig v3 102 -> 54 us; Huffman 120 (LLVM) / 131 us (Zig), now 70% of the decode time. The
  copies use `LZH_OUT_SLACK` bytes behind the output and behind `LzhScratch::literals`.
  Likely cause of the old cost is branch misprediction (inferred from the gain, no counters
  read). Keep offsets below 16 off the 16-byte path (tests `lzh: ... 16-byte step`).
  Rebuilds run in per-chunk steps: `StopRequested` (parks on a pause) and the I/O hook twice
  per chunk. Same 4 s, 2-thread, LLVM v3 run: queue found drained 11 -> 0 times (measured
  while reads of the file were still serialized, see the storage notes below).
- RAM tester: pinned worker slots (`RamThreadCountFor`: 1, 2 from 8 LPs, 3 from 24, 4 from
  32), 70% of free RAM (16 GiB cap in dynamic mode only, since 2026-11-15), pages locked
  best effort (`VirtualLock` after raising the working-set quota / `mlock`; logged);
  resumable passes of fill / verify / random / invert / complement / burst (write-side
  stress since 2026-11-15; order and fill kind alternate per pass, see verification.md).
  5700X 64 MiB smoke: invert ~2 GiB/s (random line order, R+W), burst ~5.5 GiB/s,
  descending streaming fill ~22 GiB/s vs ascending ~14 GiB/s. Random phase: `RAM_RANDOM_CHAINS` = 16 interleaved
  dependent chains, `words/32` reads per pass. 5700X single-thread micro-benchmark (1 GiB,
  no background load, 2026-10-08): 1 chain 12 M/s, 8 chains 77 M/s, 12 chains 113 M/s,
  16-32 chains 133 M/s (saturated) -> 16. In-app 512 MiB: write ~20 GiB/s, verify ~25 GiB/s,
  random ~70 M reads/s.
  2026-12-17 (one core, idle 5700X, 512 MiB-1 GiB): the 2026-11-20 evidence rewrite of
  `VerifyPattern` (per-line branch + index list) had cut v3 builds from 26 to 11-12 GiB/s;
  an unconditional 512-word difference array vectorizes again (26 GiB/s, Zig and LLVM; x86-64
  baseline ~15.5). Keep that loop free of per-word or per-line branches. Inversion prefetch
  distance (LLVM v3): 4 lines 4.7, 16 lines 6.0, 24-48 lines 7.2 GiB/s -> 24 (Zig v3: 4.9).
  Power effect not measured.
- I/O streamer (2026-10-08): the stream slot runs decompression jobs and calls
  `IoStreamer::Service` after every pass (~0.2 ms). Windows: 8 overlapped uncached 256 KiB
  reads in flight, completion checked via `HasOverlappedIoCompleted` (memory read, no
  syscall), so the worker never parks. Before: 1 synchronous read per loop, thread ~22% busy
  (5700X NVMe, 6-thread steady). After: all 6 threads 96-100%, I/O ~2.3 GiB/s verified,
  service calls with all reads pending 6%, queue drained 0.4%.
- I/O streamer rework (2026-11-15): queue depth 16, mixed read sizes (4 KiB-1 MiB, weights
  8/12/40/15/13/8/4 %), sector-aligned offsets, budgeted generation rewrites (64 KiB chunks,
  ~2 GiB/h; `--io-readonly` opts out), mismatch classification by uncached re-read,
  `--io-path`. Bounded 3 s smoke on the dev machine: ~10,800 reads/s (~1.7 GB/s), 29 rewrites,
  0 mismatches (mean read is ~160 KiB, so MB/s is lower than the 256 KiB-only streamer:
  more requests, less bandwidth). Platform back ends live in `IoBackend*.cpp`; Linux
  (`io_submit`) and macOS (POSIX AIO) are compile-tested only. Power effect unmeasured.
- **Serialized reads on Windows (2026-11-21 to 2026-12-17, `8b8a3df`):** the file was written
  through a cached handle that stays open for delete-on-close. While such a handle exists,
  uncached overlapped reads of the file run one at a time (submission stays asynchronous, so
  nothing looks wrong): raw test on a 970 EVO, 64 KiB reads 417 MiB/s at QD1 and at QD32,
  256 KiB 1090 at both. With an uncached creating handle: 2381 and 2504 MiB/s at QD32.
  One worker at QD16: ~850 -> ~2350 MiB/s. `overtakes` (stop line: `completed ahead of an
  older request N`) is 0 when requests are serialized. Never open the test file cached.
- Storage-only, 16 workers x QD1 (user run, 970 EVO 1 TB): 2.5 GiB/s total = the drive's
  ceiling in the raw test, 42 W package. Verification runs at ~16 GiB/s per core, so reading
  and checking alone cannot load the CPU (4% total CPU time).
- Storage-only with compressed blocks (2026-12-17, 16 workers, 7 s runs): 30% CPU time at
  2344 / 2433 / 2464 MiB/s with 1 / 2 / 4 requests per worker (30 / 31 / 29%) -> 2. About
  16k blocks/s, half of what 16 decode-only threads reach; the drive stays the limit.
  Package power not measured yet.

## Placement and load patterns

- Worker slots: fastest cores first, SMT primaries before siblings (partial loads spread
  over physical cores; the last slots get decompress and I/O in steady mode, the RAM testers are spread since
  2026-12-17; power effect unmeasured). Every role,
  including the RAM tester and I/O stream, is one pinned slot: no oversubscription
  (`PlanWork`, `src/engine/Scheduler.cpp`).
- Dynamic mode (`Patterns.cpp`): 16 phases ordered heat soak first, then RAM load, pulses/steps,
  frames, hot drop and boost phases, random mixes last. Synchronized
  pulses (TSC epoch, pause-spin off-window) reach 250 us periods; on/off steps park jobs
  in place (verified, not aborted). Rejected: 100 ms compute<->decompress swaps (aborted
  the compute job at every swap; replaced by the SMT-mix phase).
- Single-core phases (2026-12-17): before, a core got about 2-3 s of single-core time per 120 s
  loop and needed three loops for all load types. Now 3 s per core and loop in the sweep (cap 48 s),
  all load types per visit (`SweepPlan`; below 2 s dwell one of three alternates per sweep; the phase counts `SweepVisits`, not time, because rounded-down windows let an extra visit start with 17, 18, 22, ... cores), and
  shuffled decks (`CoreDeck`) instead of independent random cores in hot drop and bursts. Single-core
  time cannot run in parallel: more of it only comes from a longer loop or from Core Cycle.
- Game frames (2026-12-17): partial load with idles of milliseconds and wake-ups by other cores;
  5700X, 10 threads, 8 s: 7,000 and 27,000 handoffs in two runs (random parameters; the lower one
  beside a build), 0 errors. Package power
  not measured (low by design).
- `simd-mix` (2026-12-17): 7473 TSC cycles per complexity unit against 6602 for avx2 (5700X,
  `--perf-stats`), so jobs take about as long; same checksum from LLVM, Zig and MSVC. Package power
  not measured; it exists for coverage (other ports and bypass paths), not for power.
- Core-cycle mode: one thread per physical core (max boost; Curve-Optimizer style faults). On
  Auto it rotates all load types, constant and in bursts; until 2026-12-17 it ran only the widest
  SIMD ISA, which lowers the boost clock.
- Hot drop (2026-12-17): silicon cools within a fraction of a second, so a light-load phase after
  a 50% duty phase was not hot. Every 1 s window now starts with its own all-core burst.
- RAM load phase (2026-12-17): 5700X, `--threads 10 --ram-mb 4096`, one loop: 140 GiB verified in
  8 s with 8 testers (verify ~5.5 GiB/s each, ~44 GiB/s together) against 82 GiB with 2 testers in
  the all-units phase. Locking 512 MiB took 0.2 s with 2 and ~0.45 s with 6 testers at once.
- Rejected (2026-12-17, external proposal): same-bank row patterns (needs physical addresses),
  complementary beats for full bus toggling (per-beat scrambling removes it), holding the ISA in the
  random mix to save pairs (both halves are issued back to back; a switch costs about one pair).
  Open, only with evidence: streaming copy phase, larger write bursts. (Cross-core handoff was added
  with the frame phase.)

## Build flags

- Kept: `-O3 -funroll-loops -flto -fstrict-aliasing -fno-stack-protector
  -fomit-frame-pointer` (strict aliasing promoted to default by P007c: +1.9 W on the
  realistic sim; type-punning through unrelated pointer types is UB — use memcpy).
- Removed: `-ffast-math` (bit-reproducibility; no effect on intrinsic kernels or integer
  workloads), `-fno-asynchronous-unwind-tables` (crash stacks; metadata only),
  `-fno-strict-aliasing` (P007c).
- `-mprefer-vector-width=512` on v4 targets.
- **Synthetic kernel objects** (`SynthKernels.cpp`, `SynthKernelsX86.cpp`) are compiled
  separately by `scripts/build_kernels.py`: same flags, but `-fno-lto -ffp-contract=off
  -fno-slp-vectorize`. Reason (2026-10-03, disassembly of the shipped LLVM v3 binary):
  LLVM's SLP vectorizer packed the integer mul/rotate/xor chains into ymm/zmm registers,
  so the AVX2 loop spilled/reloaded three ymm registers per block and the 128-bit
  "SSE2" kernel ran ymm integer code on v3 builds. LTO re-runs SLP at link time, hence
  native objects. Now: 0 ymm/zmm stack ops, 8 explicit FMAs + 16 MUL + 8 ADD + 8 SUB
  per wide kernel, one DIV per block in every x64 build (`tests/run_tests.py`
  `test_kernel_codegen`); the `win-v3-slp` variant reproduces the spills. Zig v3 (Clang 20)
  showed no ymm spills before the change. Package-power effect: +4.4 W AVX2 on 5700X
  (see [power-ledger.md](power-ledger.md) P004).
- **Native MSVC comparison build** (`bin/x64-msvc-v3`): `/O2 /Ob3 /fp:strict /arch:AVX2
  /GL` (+`/LTCG`), kernels `/GL-` with `#pragma loop(no_vector)` on the block loop.
  Every object uses the same `/arch`: header inline functions are COMDATs and the linker
  may keep any object's copy, so a file-wide `/arch:AVX512` (tried first) put AVX-512
  `Rotl64`/`Mix64`/`std::clamp` candidates into an AVX2 binary. MSVC emits the explicit
  `_mm512` intrinsics without `/arch:AVX512`. Golden checksums match the Clang builds (AVX2/SSE2/sim checked on the 5700X; AVX-512
  compile-tested only).
- **PGO scope** (`scripts/build_kernels.py:compile_kernels`): profile generation/use
  stays on main/realistic code; native synthetic objects keep their established
  flags. Whole-program training on this AVX2 host left explicitly hot AVX-512
  cold and produced a backend warning. Boundary regression tests ensure both
  profile modes leave kernels unchanged without removing parent-command flags,
  strict FP, symbols or optimization. Profile builds log this boundary. P008
  measured no power benefit; PGO remains opt-in, with local generated profiles.
- **Promotion rule (2026-10-06):** build defaults are the measured-best
  variant. Accepted settings live in `build.py`'s default flags (explicit
  `-fstrict-aliasing`, `-funroll-loops`, `-fno-math-errno`...), the kernel-object
  flags and the `Workloads.h` knob defaults (512 KiB x 1 round) — never behind
  opt-in variants. `tests/run_tests.py::test_default_build_is_best_variant`
  pins the accepted flag set and rejects variant-only settings in defaults.
- **One-setting comparison builds** (never packaged): `win-v3-nounroll` (no
  `-funroll-loops`), `win-v3-strictalias-off` (pre-P007c `-fno-strict-aliasing`
  default; `win-v3-strictalias` stays a compat alias), `win-v3-znver3`
  (`-mtune=znver3`), `win-v3-nolto`, `win-v3-slp`
  (kernels with SLP, i.e. the old codegen), `zig-v3-nounroll`.

## Tuning / measuring

Procedure, decision rules and tooling: [power-optimization.md](power-optimization.md);
results and hypothesis backlog: [power-ledger.md](power-ledger.md). Manual only (full CPU
load); never part of tests. Essentials:

- `scripts/power_measure.py` (wrappers `measure.ps1`, `sweep_power.ps1`) self-elevates via
  UAC, runs all logical CPUs compute-only in benchmark mode (default A/B:
  8 s warm-up + 15 s window, 5 repeats, no preheat) — interleaves
  baseline/candidates in shuffled order per repeat and reports paired deltas of package
  power and effective clock (plus temperature, Vcore, jobs/s).
- Samples come from `Power sample: ... watts= jobs= eff_mhz= temp_c= vcore_v=` log lines
  (one streaming PowerReader, contiguous 1 s windows, every reading logged); runs with
  failures, < 80% of the expected readings or > 3 s gaps are rejected.
- Golden values are computed at startup, so tuning builds verify themselves. After
  changing defaults, re-record golden checksums
  (`python tests/run_tests.py --stress --record-golden`).
- Runs near the configured diagnostic temperature threshold are flagged for
  possible thermal constraints; this does not prove a hardware cap or throttling.
- No architecture-specific tuning/builds: use general compiler/code changes
  (user instruction 2026-10-04; [runbook](power-optimization.md#hard-rules)).
- Current Zig general-flag checks P029–P033: O2 and default unrolling emitted
  identical realistic instructions; loop-vectorizer-off was inconclusive, SLP-off
  lowered realistic benchmark-window power. No default changes retained.
- P036–P038: current Zig no-LTO remains inconclusive (+0.0 ±2.0 W
  realistic); no-jump-tables lowers realistic power (−2.9 ±1.9 W).
  A 768 KiB one-round buffer does not establish a gain over 512 KiB
  (scalar −0.8 ±1.2 W, AVX2 −0.9 ±1.4 W). Five paired benchmark-window
  repeats each, all 16 compute workers; none retained. The same baseline
  measures 111.6/134.6/148.0 W this round; only AVX2 is in the requested
  band. This does not prove that the default buffer/compiler is globally best.

## Rejected / superseded

| Approach | Status |
|---|---|
| `r = r*1.000001 + mem` accumulation kernels (all designs before 3.6) | Overflow to `inf`; replaced by unitary butterflies |
| GPR IDIV chains as main integer load | Collapsed to 0 and serialized the loop |
| Pure reg-reg FMA (2026-05-14), L1-only sparse stores (2026-06-07) | Measured with `inf` data; superseded, could be re-evaluated via knobs |
| Thread/process priority boost | Rejected: can starve the OS |
| Full-memory minidumps | Rejected: would include multi-GiB RAM test buffer |
| Extra scaled-Hadamard FP-pipe fill per block (P044) | Rejected 2026-10-06: -5.1 +-1.6 W scalar at constant bytes/block (traffic-rate loss outweighs the activity gain) |
| Deeper divider-feedback chains / block interleave (P046) | Rejected 2026-10-06: -4.2 +-0.9 W scalar (added GPR work raises instruction cost more than the interleave saves) |
| Far-pair rotation streaming (P047, P044+P045 synthesis) | Deprioritized 2026-10-06 at gate: rotation chains delay store data, -15% traffic rate vs P045 |
| `-funroll-all-loops` (P049) | No-op 2026-10-06: identical workload instructions to the default |
| Wider repeated far-swap groups, N = 4/8/16 (P055) | Rejected 2026-10-06: −0.3 / −3.7 / −8.5 W scalar, −0.3 / −4.3 / −11.6 W avx2 (L1-hitting repeat traffic displaces butterfly work) |
| Software prefetch of the block streams (P055 probe) | No speedup at 8–64 vectors distance (HW prefetch already covers the sweeps); not power-tested |
| Storage: block on any finished transfer instead of the oldest (`WaitForMultipleObjects`) | Dropped 2026-12-17: 2189/2183/2220 vs 2046/2127/2196 MiB/s at QD16, 1613/1446/1356 vs 1583/1568/1546 at QD4 (3 runs each, one blocking worker, parallel reads): no consistent gain. Cannot matter with 16 storage-only workers (one request each). An I/O completion port is not justified either |
| Replacing the DIV in `HashBytes` to raise decompression power | Not done: 1.8 us of ~270 us per pass (2026-12-17) |
| Far stream with skipped lines (stride 8 + 4 group, P057) | Neutral 2026-10-06 (−0.1 ±0.4 W): the stream must be contiguous |

## Open questions

- Open gap (2026-10-06): **realistic sim 111.5 W** versus the 115–120 W target
  in P048/P050. Tested compiler/codegen settings have not closed it (P048
  interleave retest +0.0 +-0.8 W at ten pairs, P050 strict-aliasing recheck
  -2.1 +-0.8 W confirming P007c). These experiments do **not** prove all
  permitted tuning is exhausted or a workload change is necessary. The sim's
  source remains pinned; general compiler/codegen/scheduling ideas remain
  eligible for measured rechecks. Synthetic modes are in
  band after P045/P058 (avx2 ~151.4–151.9 W, scalar ~139.5 W in 8+15 s
  session frames; the user reported ~133 W scalar for the pre-P058 binary in the GUI benchmark, ~3.6 W below this frame — duration/conditions differ, cause unverified). AVX2 run-to-run variability and thermal flags remain open; the
  backlog lives in [power-ledger.md](power-ledger.md).
- Other CPUs and AVX-512 systems need their own measurements of the general
  builds. CPU-family-specific defaults/builds are excluded by the current user
  constraint; selectable ISA compatibility tiers remain supported.

## Known limits of the realistic sim (scalar-sim)

- **No OS allocator or page-fault cost.** The V5 model keeps all working memory in
  per-thread, reused buffers (no `malloc`/`free` in the hot path, checked by the
  `realistic V5 hot files construct no local std::vector` source test). A real
  driver compile also pays heap allocation, page faults on first touch and kernel
  time, which flatten many-core scaling (shared allocator locks, page-table
  contention). The sim therefore scales more ideally across cores than a real
  compile. Deliberately **not** modelled: it would make scores depend on the OS
  allocator and VM settings, hurting comparability between machines.
- **No calibration against a real compile yet (B4).** IPC, branch / instruction-cache /
  data-cache miss rates, thread scaling and SMT yield have not been compared with a
  real driver compile; code footprint (`kReplicas`) and the corpus mix are
  unvalidated. Needs a hardware-counter tool and a reference workload (for example a
  Fossilize replay) supplied by the user; do not install tools to get it.
- **Corpus gaps (B3, planned as workload revision 2):** no local arrays with real
  mem2reg/SROA, no `switch`, no loops with early exit / `discard`, and the reader's
  share of time (~4%) is below a realistic 10-15% because metadata/type blocks are
  not parsed. Until then the sim under-represents those compiler paths.
- Power for all V5 changes since P073 is unmeasured (ledger P073-P077).
