#!/usr/bin/env python3
"""
ShaderStress test runner.

Default: lightweight tests only (CLI contract, source invariants, the in-binary
--self-test unit suite). Nothing here starts the multi-threaded stress run.

    python tests/run_tests.py                          # lightweight tests
    python tests/run_tests.py --stress                 # + short low-thread smoke runs and golden checksums
    python tests/run_tests.py --sanitize               # + UBSan and ASan builds running --self-test
    python tests/run_tests.py --stress --record-golden # re-record golden checksums (after intended kernel changes)
    python tests/run_tests.py --bin <path>             # use a specific binary
"""

import glob
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest import mock
import contextlib
import io

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOLDEN_FILE = os.path.join(os.path.dirname(__file__), "golden_values.json")
IS_WINDOWS = sys.platform == "win32"
EXE = "ShaderStress.com" if IS_WINDOWS else "shaderstress"

# Smoke runs must stay light: few threads, tiny RAM/IO footprints, seconds.
LIGHT = ["--threads", "2", "--ram-mb", "64", "--io-mb", "16", "--quiet"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def find_binary():
    for rel in ("x64-llvm", "x64-llvm-v3", "linux-x64", "linux-arm64", "macos-arm64"):
        c = os.path.join(PROJECT_ROOT, "bin", rel, EXE)
        if os.path.exists(c):
            return c
    matches = glob.glob(os.path.join(PROJECT_ROOT, "bin", "**", EXE), recursive=True)
    matches = [m for m in matches if not re.search(r"-(ubsan|asan|tsan)", m)]
    return matches[0] if matches else None


# Binaries write ShaderStress.log / Crash_* into their working directory; keep
# those out of the repo root.
WORK_DIR = os.path.join(PROJECT_ROOT, "bin", "test-work")


def run(binary, args, timeout=60):
    os.makedirs(WORK_DIR, exist_ok=True)
    try:
        r = subprocess.run([binary] + args, capture_output=True, timeout=timeout, cwd=WORK_DIR)
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except FileNotFoundError:
        return -2, "", "FILE NOT FOUND"


PASS = 0
FAIL = 0


def check(ok, msg, detail=""):
    global PASS, FAIL
    if ok:
        print(f"  [OK] {msg}")
        PASS += 1
    else:
        print(f"  [FAIL] {msg}" + (f"\n         {detail.strip()[:600]}" if detail else ""))
        FAIL += 1


def _read(name):
    with open(os.path.join(PROJECT_ROOT, name), "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _extract_function(src, name):
    start = src.index(f"uint64_t {name}")
    brace = src.index("{", start)
    depth = 0
    for pos in range(brace, len(src)):
        if src[pos] == "{":
            depth += 1
        elif src[pos] == "}":
            depth -= 1
            if depth == 0:
                return src[start:pos + 1]
    raise ValueError(f"function not closed: {name}")


def _stable_source_hash(text):
    normalized = "\n".join(line.rstrip() for line in text.splitlines())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def arch_key():
    m = platform.machine().lower()
    return "arm64" if ("arm" in m or "aarch64" in m) else "x64"


# ---------------------------------------------------------------------------
# Lightweight CLI contract tests
# ---------------------------------------------------------------------------

def test_help(b):
    ret, out, _ = run(b, ["--help"])
    check(ret == 0 and "Usage:" in out and "--mode" in out and "corecycle" in out and
          "--threads" in out and "--self-test" in out, "--help lists modes and new options")


def test_version(b):
    ret, out, _ = run(b, ["--version"])
    version = _read("VERSION").strip()
    check(ret == 0 and f"ShaderStress {version}" in out, "--version matches VERSION file", out)


def test_self_test(b):
    ret, out, err = run(b, ["--self-test"], timeout=120)
    check(ret == 0 and "ALL PASSED" in out and "[FAIL]" not in out, "--self-test unit suite",
          out[-1500:] + err)


def test_hash_roundtrip(b):
    ret, out, _ = run(b, ["--hash-roundtrip"])
    check(ret == 0 and "roundtrip OK: SS4-" in out, "--hash-roundtrip (SS4 with score and power)", out)
    ret, out, _ = run(b, ["--verify", "SS3-N3SPo3OHZ3cRH9RF"])
    check(ret == 0 and "R0: 12345 jobs/s" in out and "legacy SS3" in out,
          "--verify still decodes a legacy SS3 hash", out)


INVALID_ARGS = [
    (["--mode", "storage", "--no-io"], 2, "--mode storage", "storage mode needs the storage tester"),
    (["--mode", "storage", "--isa", "avx2"], 2, "--mode storage", "storage mode runs no compute ISA"),
    (["--mode", "decompress", "--no-decompress"], 2, "--mode decompress",
     "decode-only mode rejects disabling its workload"),
    (["--mode", "steady", "--decomp-seed", "24301"], 2, "--decomp-seed requires",
     "decompression seed requires decode-only mode"),
    (["--mode", "steady", "--decomp-core", "1"], 2, "--decomp-core requires",
     "decompression core requires decode-only mode"),
    (["--mode", "steady", "--io-depth", "65"], 2, "--io-depth requires",
     "I/O depth is capped at 64 slots"),
    (["--verify", "SS3-0000000000000000"], 4, "INVALID", "--verify invalid hash"),
    (["--verify", "not-a-hash"], 4, None, "--verify malformed"),
    (["--verify", "SS4-zzzzzzzzzzzzzzzzzzzzzz"], 4, "INVALID", "--verify SS4 overflow"),
    (["--verify", "SS4-0000000000000000000000"], 4, "INVALID", "--verify SS4 bad check bits"),
    (["--verify", ""], 4, None, "--verify empty"),
    (["--verify", "XX3-0000000000000000"], 4, None, "--verify bad prefix"),
    (["--nonexistent"], 2, None, "unknown option"),
    (["--mode"], 2, None, "--mode missing value"),
    (["--mode", "invalid", "--duration", "1"], 2, None, "--mode invalid value"),
    (["--isa"], 2, None, "--isa missing value"),
    (["--repro", "1", "1", "--benchmark"], 2, None, "--repro + --benchmark"),
    (["--verify", "SS3-0000000000000000", "--mode", "steady"], 2, None, "--verify + --mode"),
    (["--verify", "SS3-0000000000000000", "--wizard"], 2, None, "--verify + --wizard"),
    (["--verify", "SS3-0000000000000000", "--isa", "avx2"], 2, None, "--verify + --isa"),
    (["--verify", "SS3-0000000000000000", "--no-ram"], 2, None, "--verify + --no-ram"),
    (["--no-avx512"], 2, None, "modifier without action"),
    (["--threads", "4"], 2, None, "--threads without action"),
    (["--duration", "0"], 2, None, "--duration 0"),
    (["--max-duration", "0"], 2, None, "--max-duration 0"),
    (["--repro"], 2, None, "--repro missing args"),
    (["--repro", "1"], 2, None, "--repro partial args"),
    (["--repro", "1", "0"], 2, None, "--repro complexity 0"),
    (["--repro", "1", "60000000"], 2, None, "--repro complexity above limit"),
    (["--repro", "1", "10", "--threads", "2"], 2, None, "--repro + --threads"),
    (["--repro", "1", "10", "--no-decompress"], 2, None, "--repro + --no-decompress"),
    (["--no-decompress"], 2, None, "--no-decompress without action"),
    (["--mode", "steady", "--threads", "0", "--duration", "1"], 2, None, "--threads 0"),
    (["--mode", "steady", "--threads", "x", "--duration", "1"], 2, None, "--threads non-numeric"),
    (["--mode", "steady", "--dwell", "5", "--duration", "1"], 2, None, "--dwell outside corecycle"),
    (["--mode", "corecycle", "--dwell", "0", "--duration", "1"], 2, None, "--dwell 0"),
    (["--mode", "steady", "--ram-mb", "8", "--duration", "1"], 2, None, "--ram-mb below minimum"),
    (["--mode", "steady", "--io-mb", "1", "--duration", "1"], 2, None, "--io-mb below minimum"),
    (["--mode", "steady", "--duration", "1", "--io-path", os.path.join(PROJECT_ROOT, "no-such-dir-5e1f")],
     2, None, "--io-path missing directory"),
    (["--mode", "steady", "--duration", "1", "--io-path"], 2, None, "--io-path missing value"),
    (["--mode", "steady", "--duration", "1", "--phase", "2"], 2, "--phase requires", "--phase outside dynamic mode"),
    (["--mode", "dynamic", "--duration", "1", "--phase", "17"], 2, None, "--phase above the last phase"),
    (["--stop-on-error"], 2, None, "--stop-on-error without action"),
    (["--stop-on-whea"], 2, None, "--stop-on-whea without action"),
    (["--mode", "ram", "--isa", "avx2"], 2, "--mode ram", "RAM mode runs no compute ISA"),
    (["--mode", "ram", "--no-ram"], 2, "--mode ram", "RAM mode needs the RAM tester"),
    (["--mode", "compile", "--isa", "avx2"], 2, "--mode ram and compile", "compile mode runs one workload"),
    (["--mode", "steady", "--duration", "1", "--cpu", "0"], 2, "--cpu requires", "--cpu without --repro"),
    (["--repro", "1", "10", "--cpu", "x"], 2, "--cpu requires", "--cpu non-numeric"),
    (["--repro", "1", "10", "--cpu"], 2, None, "--cpu missing value"),
    (["--mode", "steady", "--duration", "1", "--test-fault", "x"], 2, None, "--test-fault unknown kind"),
    (["--io-readonly"], 2, None, "--io-readonly without action"),
    (["--repro", "1", "10", "--io-readonly"], 2, None, "--repro + --io-readonly"),
    (["--mode", "benchmark", "--duration", "60"], 2, None, "benchmark with custom duration"),
    (["--mode", "benchmark", "--isa", "simd-mix"], 2, "no benchmark score", "simd-mix has no benchmark"),
    (["--power-window", "23"], 2, None, "power window needs explicit benchmark mode"),
    (["--mode", "steady", "--power-window", "23"], 2, None, "power window rejects steady mode"),
    (["--mode", "benchmark", "--power-window", "24"], 2, None, "power window above 23 s"),
    (["--mode", "benchmark", "--power-window", "0"], 2, None, "power window zero duration"),
    (["--mode", "benchmark", "--power-window"], 2, None, "power window missing duration"),
    (["--mode", "benchmark", "--power-window", "23", "--duration", "180"], 2, None, "power window conflicting duration"),
    (["--mode", "benchmark", "--power-window", "23", "--wizard"], 2, None, "power window conflicting wizard"),
    (["--mode", "benchmark", "--power-window", "23", "--self-test"], 2, None, "power window conflicting diagnostics"),
    (["--benchmark", "--mode", "steady"], 2, None, "--benchmark + other mode"),
    (["--challenge", "abc"], 2, None, "--challenge without benchmark mode"),
    (["--verify-result"], 2, None, "--verify-result missing value"),
    (["--verify-result", "x.json", "--mode", "benchmark"], 2, None, "--verify-result + --mode"),
    (["--verify-result", "x.json", "--repro", "1", "1"], 2, None, "--verify-result + --repro"),
    (["--verify-result", "x.json", "--no-ram"], 2, None, "--verify-result + --no-ram"),
    (["--verify-result", "no-such-result.json"], 4, "Cannot read", "--verify-result missing file"),
    (["--mode", "steady", "--challenge", "abc", "--duration", "1"], 2, None, "--challenge with steady mode"),
    (["--mode", "benchmark", "--challenge"], 2, None, "--challenge missing value"),
    (["--mode", "benchmark", "--challenge", "a b"], 2, None, "--challenge with a space"),
    (["--mode", "benchmark", "--challenge", "x" * 513], 2, None, "--challenge longer than 512"),
    (["--mode", "benchmark", "--challenge", "café"], 2, None, "--challenge non-ASCII"),
    (["--mode", "benchmark", "--bench-window", "0"], 2, None, "--bench-window 0"),
    (["--mode", "benchmark", "--bench-window", "181"], 2, None, "--bench-window above 180"),
    (["--mode", "steady", "--bench-window", "5"], 2, None, "--bench-window outside benchmark"),
    (["--mode", "benchmark", "--power-window", "5", "--bench-window", "5"], 2, None,
     "--bench-window + --power-window"),
    (["--mode", "benchmark", "--power-window", "5", "--challenge", "abc"], 2, None,
     "--challenge + --power-window"),
]


def test_invalid_args(b):
    for args, code, needle, name in INVALID_ARGS:
        ret, out, err = run(b, args)
        ok = ret == code and (needle is None or needle in out + err)
        check(ok, f"{name} -> exit {code}", f"exit {ret}: {out}{err}")


# ---------------------------------------------------------------------------
# Source-invariant regression tests (read-only)
# ---------------------------------------------------------------------------

def test_invariant_realistic_unchanged(b):
    """RunRealisticCompilerSim_V3 is user-pinned. Only change: 3.6.0 masked the
    rotate's right-shift count (`>> 64` was UB when src2 & 63 == 0; found by
    UBSan). Output is bit-identical (golden checksum 0x58b1a15ca01f7216, now
    checked on the `x64-zig-v3-simv3` comparison build)."""
    src = _read("src/workloads/WorkloadRealistic.cpp")
    actual = _stable_source_hash(_extract_function(src, "RunRealisticCompilerSim_V3"))
    check(actual == "02290c1a756fd7099c973a4ea1662617c8fb92200ac9f26fcf6c477c2ffb3270",
          "RealisticCompilerSim_V3 source hash unchanged", actual)


def test_invariant_kernels_unitary_bounded(b):
    """Synthetic kernels: unitary butterflies (|w| == k), no inf-prone growth."""
    hdr = _read("src/workloads/Workloads.h")
    inc = _read("src/workloads/SynthKernel.inc")
    m_re = re.search(r"SYNTH_TW_RE = ([0-9.e-]+);", hdr)
    m_im = re.search(r"SYNTH_TW_IM = ([0-9.e-]+);", hdr)
    m_k = re.search(r"SYNTH_SCALE = ([0-9.e-]+);", hdr)
    ok = bool(m_re and m_im and m_k)
    if ok:
        wr, wi, k = float(m_re.group(1)), float(m_im.group(1)), float(m_k.group(1))
        ok = abs((wr * wr + wi * wi) - 0.5) < 1e-15 and abs(k * k - 0.5) < 1e-15
    old_growth = "1.000001" in _read("src/workloads/SynthKernels.cpp") + inc
    check(ok and not old_growth and "SK_BFLY_CONJ" in inc and "SK_STORE(pa, ar)" in inc,
          "synthetic kernels are unitary (bounded, error-preserving)")


def test_invariant_kernels_preemptible_and_strict_fp(b):
    inc = _read("src/workloads/SynthKernel.inc")
    k = _read("src/workloads/SynthKernels.cpp") + _read("src/workloads/SynthKernelsX86.cpp")
    build = _read("build.py")
    check("StopRequested()" in inc and k.count("#pragma clang fp contract(off)") >= 3 and
          '"-ffast-math"' not in build and "NOINLINE uint64_t RunComputeWorkload" in k,
          "kernels preemptible, contract(off), no -ffast-math, single dispatch body")


def test_invariant_paired_verification(b):
    worker = _read("src/engine/Worker.cpp")
    check("GlobalPairTable().Submit" in worker and "ResolveMismatch" in worker and
          "g_Golden.values[type]" in worker and "RunDecompressJob" in worker,
          "every compute job paired + golden checks + verified decompression")
    check("RelayActive(mode)" in worker and "mode != MODE_BENCHMARK" in worker,
          "cross-core repeats of single-core phases never run in the benchmark")


def test_invariant_event_driven_scheduler(b):
    sched = _read("src/engine/Scheduler.cpp")
    worker = _read("src/engine/Worker.cpp")
    check("s_workCv.wait" in sched and "sleep_for(1ms)" not in worker and
          "s_auxCv" not in sched and "WorkerSlotForCoreRank" in _read("src/core/Topology.h"),
          "workers wake on events (no idle polling), topology-aware slots")
    publish = sched[sched.index("void PublishAssignment("):]
    check(publish.index("SetHandoffRing(") < publish.index("g_App.assignment = a.Pack()") and
          sched.count("SetHandoffRing(") == 1 and "HandoffRingFor(gen)" in worker,
          "a frame window's packets are published with its assignment, not before it")
    dog = _read("src/engine/Watchdog.cpp")
    reset = dog[dog.index("g_App.resetTimer.exchange(false)"):dog.index("currentRunning && !lastRunning")]
    check("stalls.Reset()" in reset and "JournalRefresh();" in dog,
          "every run starts with fresh stall counts; the watchdog keeps the run record current")


def test_invariant_aux_roles_on_pinned_workers(b):
    worker = _read("src/engine/Worker.cpp")
    ram = _read("src/engine/RamStress.cpp")
    io = (_read("src/engine/IoStress.cpp") + _read("src/engine/IoBackendWin.cpp") +
          _read("src/engine/IoBackendPosix.cpp"))
    sched = _read("src/engine/Scheduler.cpp")
    check("WorkerRole::Stream" in worker and "WorkerRole::Ram" in worker and
          "std::thread" not in ram and "std::thread" not in io and
          "RamTesterThread" not in sched and "PlanWork(" in sched and
          "FILE_FLAG_OVERLAPPED" in io and "HasOverlappedIoCompleted" in io and
          "CancelIoEx" in io and "RAM_RANDOM_CHAINS" in ram,
          "RAM/I/O testers run on pinned worker slots (no extra threads), async I/O, "
          "interleaved RAM chains")


def test_invariant_dynamic_patterns(b):
    pat = _read("src/engine/Patterns.cpp")
    sched = _read("src/engine/Scheduler.cpp")
    stop = _read("src/workloads/SynthKernels.cpp")
    check("PauseWork(true)" in pat and "SetPulse(" in pat and "LogLoadSummary" in pat and
          "WaitForAssignmentChange" in stop and "PulseGate" in stop and
          "g_App.patternIsaClass = -1" in sched and "g_App.pulsePeriod = 0" in sched,
          "dynamic patterns pause/pulse jobs in place; SetWork/mode start clear pulse + ISA override")
    steady = sched[sched.index("case MODE_STEADY:"):sched.index("case MODE_DECOMPRESS:", sched.index("case MODE_STEADY:"))]
    check("STEADY_RAM_PLACE" in steady, "steady mode spreads its RAM testers over the CPU")
    # The phase stores its ISA class; jobs resolve it against the live selection.
    check("PatternWorkloadFor(cls, g_App.selectedWorkload" in pat and
          "g_App.patternWorkload" not in pat,
          "dynamic ISA override follows a manual ISA change immediately")
    worker = _read("src/engine/Worker.cpp")
    check("WaitForRole(idx, w, &gen)" in worker and "AdmitWork(role, gen)" in worker and
          "JobAdmitted();" in stop and "ctx.gen = g_App.workGen" not in stop,
          "jobs revalidate their admission (pause/role change before BeginJob is honored)")


def test_invariant_ram_io_verified(b):
    ram = _read("src/engine/RamStress.cpp") + _read("src/engine/RamPatterns.cpp")
    io = (_read("src/engine/IoStress.cpp") + _read("src/engine/IoBackendWin.cpp") +
          _read("src/engine/IoBackendPosix.cpp"))
    check("VerifyPattern" in ram and "RandomVerify" in ram and "16ull << 30" in ram and
          "InvertLinesRandomOrder" in ram and "BurstWriteVerify" in ram and "VirtualLock" in ram and
          "VerifyIoChunk" in io and "FILE_FLAG_NO_BUFFERING" in io and "O_DIRECT" in io,
          "RAM and I/O testers verify every word (70% of free RAM; 16 GiB cap in dynamic mode)")
    create = re.search(r"bool CreatePatternFile\(.*?return create_", _read("src/engine/IoBackendWin.cpp"), re.S)
    check(create is not None and "FILE_FLAG_NO_BUFFERING" in create.group(0),
          "Windows I/O file is created uncached (an open cached handle serializes all reads)")


def test_invariant_build_sanitizer_and_symbols(b):
    build = _read("build.py")
    check("global PGO_MODE, SANITIZER_MODE" in build and "SANITIZER_SUFFIX" in build and
          "--pdb=" in build and "--only-keep-debug" in build,
          "build.py: sanitizer flag takes effect, separate dirs, debug symbols emitted")


def host_has(feature_id):
    """Windows IsProcessorFeaturePresent (40 = AVX2, 41 = AVX-512F); None if unknown."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        return bool(ctypes.windll.kernel32.IsProcessorFeaturePresent(feature_id))
    except Exception:
        return None


def test_cpu_level_guard(b):
    """v3/v4 builds must refuse unsupported CPUs with a message (exit 3), not crash
    with an illegal instruction inside a static initializer."""
    for rel, feature in (("x64-llvm-v4", 41), ("x64-llvm-v3", 40)):
        exe = os.path.join(PROJECT_ROOT, "bin", rel, EXE)
        has = host_has(feature)
        if not os.path.exists(exe) or has is None:
            print(f"  [SKIP] cpu guard {rel} (binary or host feature info unavailable)")
            continue
        ret, out, err = run(exe, ["--version"])
        if has:
            check(ret == 0 and "ShaderStress" in out, f"cpu guard {rel}: supported CPU starts", out + err)
        else:
            check(ret == 3 and "requires an x86-64-v" in err, f"cpu guard {rel}: clear refusal",
                  f"exit {ret}: {out}{err}")
    build = _read("build.py")
    check("GUARD_ENTRY" in build and "constructor(101)" in _read("src/core/CpuGuard.cpp"),
          "cpu guard wired into build (PE entry / ELF constructor)")


def test_invariant_lhm(b):
    power = _read("src/core/PowerMeasure.cpp")
    hdr = _read("src/core/Common.h")
    main_src = _read("src/app/CliRun.cpp")
    check('L"lhm\\\\PawnIO_setup.exe"' in power and "ShutdownPowerMeasurement" in hdr and
          "ShutdownPowerMeasurement()" in main_src and 'L"Power sample: elapsed_ms="' in power and
          "FormatPowerSampleLog(power, " in _read("src/engine/Watchdog.cpp") and
          "TakePowerSamples(&dropped)" in _read("src/engine/Watchdog.cpp") and
          'L"PowerReader.exe --stream "' in power and "args[0] != \"--stream\"" in _read("vendor/lhm/PowerReader.cs") and
          "ParsePowerReaderOutput(line.c_str(), sample)" in power and '"lhm"' in _read("build.py"),
          "LHM power readout wiring (lhm/ subfolder, 1 s stream, every reading logged, shutdown, parser)")


def test_lhm_hash_source(b):
    """The sensor files used to be checked against a hash list from the server
    they came from: whoever could change the files could change the list too."""
    sys.path.insert(0, PROJECT_ROOT) if PROJECT_ROOT not in sys.path else None
    import build
    work = Path(WORK_DIR, "lhm-fetch")
    shutil.rmtree(work, ignore_errors=True)
    (work / "lhm-deps").mkdir(parents=True)
    good, bad = b"good\n", b"evil\n"
    digest = hashlib.sha256(good).hexdigest()
    (work / "lhm-deps" / "SHA256SUMS.txt").write_text("".join(f"{digest}  {n}\n" for n in ("a.dll", "n.txt")))
    server = {"a.dll": bad, "n.txt": good,
              "SHA256SUMS.txt": f"{hashlib.sha256(bad).hexdigest()}  a.dll\n{digest}  n.txt\n".encode()}
    with mock.patch.multiple(build, BASE_DIR=work, LHM_DEPS_FILES=["n.txt", "a.dll"], verify_signatures=lambda d: None,
                             download_file=lambda url: server[url.rsplit("/", 1)[1]], log=lambda m: None):
        refused = False
        try:
            build.fetch_lhm_deps()
        except SystemExit:
            refused = True
        check(refused and not (work / "vendor/lhm/a.dll").exists(),
              "a sensor file that differs from the committed hash is refused, whatever the server's list says")
        server["a.dll"] = good
        (work / "lhm-deps" / "n.txt").write_bytes(b"good\r\n")  # checked out with Windows line endings
        build.fetch_lhm_deps()
        check((work / "vendor/lhm/a.dll").read_bytes() == good and (work / "vendor/lhm/n.txt").exists(),
              "matching sensor files are fetched, or copied from the checkout")
    shutil.rmtree(work, ignore_errors=True)


def test_invariant_v5_hot_files_no_local_vectors(b):
    """Realistic V5 compiles reuse thread-persistent buffers (Mach, arenas): a
    local std::vector in a per-job path is a CRT allocation per compile that a
    real driver's pooled allocators avoid (Ra.cpp once built one per shader).
    Corpus generation (Corpus/Encode) runs once; lines marked `// cold:` are
    diagnostic or self-test code."""
    decl = re.compile(r"^\s+std::vector<[^;&]*?>\s+\w+\s*[({=;]")
    bad = []
    for f in sorted(glob.glob(os.path.join(PROJECT_ROOT, "src", "workloads", "WorkloadRealisticV5*.cpp"))):
        name = os.path.basename(f)
        if name in ("WorkloadRealisticV5Corpus.cpp", "WorkloadRealisticV5Encode.cpp"):
            continue
        with open(f, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if decl.search(line) and "// cold:" not in line:
                    bad.append(f"{name}:{n}")
    check(not bad, "realistic V5 hot files construct no local std::vector", ", ".join(bad))


def test_invariant_file_sizes(b):
    """AGENTS.md: keep source files roughly <= 800 lines."""
    too_big = []
    for f in glob.glob(os.path.join(PROJECT_ROOT, "src", "**", "*.*"), recursive=True):
        if not f.endswith((".cpp", ".h", ".inc", ".c")):
            continue
        with open(f, encoding="utf-8", errors="replace") as fh:
            n = sum(1 for _ in fh)
        if n > 800:
            too_big.append(f"{os.path.basename(f)}={n}")
    check(not too_big, "source files <= 800 lines", ", ".join(too_big))


def test_invariant_repo_layout(b):
    """Sources live under src/<area>/, scripts/docs/resources in their folders."""
    stray = [f for f in os.listdir(PROJECT_ROOT)
             if f.endswith((".cpp", ".h", ".inc", ".c", ".rc", ".ico", ".ps1"))]
    needed = ["src/core/Common.h", "src/workloads/Workloads.h", "src/engine/Scheduler.h",
              "src/app/Cli.h", "src/launcher/cli_launcher.c", "resources/resource.rc",
              "docs/cli.md", "scripts/sweep_power.ps1", "lhm-deps/SHA256SUMS.txt"]
    missing = [n for n in needed if not os.path.exists(os.path.join(PROJECT_ROOT, n))]
    check(not stray and not missing, "repository layout (no stray root sources)",
          f"stray={stray} missing={missing}")


def test_debug_tool_discovery(b):
    if not IS_WINDOWS:
        return
    script = os.path.join(PROJECT_ROOT, "tests", "test-debug-tool-discovery.ps1")
    if not os.path.exists(script):
        return
    discovery_tool = os.path.join(PROJECT_ROOT, "tools", "discover-debug-tools.ps1")
    if not os.path.exists(discovery_tool):
        check(False, "debug-tool discovery script unit test", "tools/discover-debug-tools.ps1 missing")
        return
    pwsh_bin = "pwsh"
    try:
        r = subprocess.run([pwsh_bin, "-NoProfile", "-File", script, "-DiscoveryScriptPath", discovery_tool],
                           capture_output=True, timeout=60, cwd=PROJECT_ROOT)
    except FileNotFoundError:
        pwsh_bin = "powershell"
        r = subprocess.run([pwsh_bin, "-NoProfile", "-File", script, "-DiscoveryScriptPath", discovery_tool],
                           capture_output=True, timeout=60, cwd=PROJECT_ROOT)
    out = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
    check(r.returncode == 0 and "regression checks passed" in out,
          "debug-tool discovery script unit test", out)


def test_security_tool_installer(b):
    if not IS_WINDOWS:
        return
    installer = os.path.join(PROJECT_ROOT, "tools", "install-security-audit-tools.ps1")
    if not os.path.exists(installer):
        return
    pwsh_bin = "pwsh"
    for name, script_name in [
        ("security installer wizard unit test", "test-installer-wizard.ps1"),
        ("security installer discovery integration unit test", "test-generic-debug-discovery-integration.ps1"),
    ]:
        script = os.path.join(PROJECT_ROOT, "tests", script_name)
        if not os.path.exists(script):
            check(False, name, f"{script_name} missing")
            continue
        try:
            r = subprocess.run([pwsh_bin, "-NoProfile", "-File", script, "-InstallerPath", installer],
                               capture_output=True, timeout=60, cwd=PROJECT_ROOT)
        except FileNotFoundError:
            r = subprocess.run(["powershell", "-NoProfile", "-File", script, "-InstallerPath", installer],
                               capture_output=True, timeout=60, cwd=PROJECT_ROOT)
        out = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
        check(r.returncode == 0 and "checks passed" in out, name, out)


def test_build_comparisons(b):
    sys.path.insert(0, PROJECT_ROOT) if PROJECT_ROOT not in sys.path else None
    import build
    from scripts import build_kernels, build_msvc
    from scripts.build_options import select_configs
    base = set(build.common_cxx_flags("bin/x64-llvm-v3"))
    nounroll = set(build.common_cxx_flags("bin/x64-llvm-v3-nounroll"))
    alias_off = set(build.common_cxx_flags("bin/x64-llvm-v3-strictalias-off"))
    zen = set(build.common_cxx_flags("bin/x64-llvm-v3-znver3"))
    interleave1 = set(build.common_cxx_flags("bin/x64-llvm-v3-interleave1"))
    check(base - nounroll == {"-funroll-loops"} and not nounroll - base and
          alias_off - base == {"-fno-strict-aliasing"} and not base - alias_off and
          zen - base == {"-mtune=znver3"} and
          interleave1 - base == {"-mllvm", "-force-vector-interleave=1"} and
          not base - interleave1, "comparison flags vary one setting at a time")
    simv3 = set(build.common_cxx_flags("bin/x64-zig-v3-simv3"))
    zig_base = set(build.common_cxx_flags("bin/x64-zig-v3"))
    check(simv3 - zig_base == {"-DSHADERSTRESS_REALISTIC_V3"} and not zig_base - simv3 and
          [c[1] for c in select_configs(["x64-zig-v3-simv3"])] == ["bin/x64-zig-v3-simv3"] and
          all(c[1] != "bin/x64-zig-v3-simv3" for c in select_configs(["all"])),
          "realistic V3 comparison build: one define, explicit-only, never packaged")
    check(any(c[0].endswith("-msvc") for c in select_configs(["all"])) and
          select_configs(["msvc"]) == select_configs(["x64-msvc-v3"]) and
          len(select_configs(["win-v3", "win-v3"])) == 1, "MSVC default/explicit targets and deduplication")
    with mock.patch.object(build, "BUILD_OUTPUT_SUFFIX", "-tuning"):
        check(build.effective_out_dir("bin/x64-llvm-v3") == "bin/x64-llvm-v3-tuning" and
              set(build.common_cxx_flags("bin/x64-llvm-v3-nounroll-tuning")) == nounroll,
              "tuning outputs isolated; compiler comparisons preserved")
    completed = subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
    with mock.patch("scripts.compile_pool.subprocess.run", return_value=completed) as run_compile:
        sources, warnings = build_kernels.compile_kernels(
            ["clang", "-O3", "-flto", "-g", "-fsanitize=undefined"],
            list(build.SRC_COMMON), Path(WORK_DIR), Path(PROJECT_ROOT))
        commands = [c.args[0] for c in run_compile.call_args_list]
        check(len(commands) == len(build_kernels.KERNEL_SOURCES) == 3 and all("-fno-slp-vectorize" in c and "-flto" not in c and
              "-ffp-contract=off" in c and "-fsanitize=undefined" in c for c in commands) and
              "src/workloads/WorkloadRealistic.cpp" in sources and not warnings,
              "only synthetic objects isolated; sanitizers/strict FP preserved")
    for profile in ("-fprofile-generate", "-fprofile-use=fixture.profdata"):
        command = ["clang", "-O3", "-flto", "-g", profile]
        with mock.patch("scripts.compile_pool.subprocess.run", return_value=completed) as run_compile:
            sources, warnings = build_kernels.compile_kernels(
                command, list(build.SRC_COMMON), Path(WORK_DIR), Path(PROJECT_ROOT))
            commands = [c.args[0] for c in run_compile.call_args_list]
            check(len(commands) == len(build_kernels.KERNEL_SOURCES) == 3 and all(profile not in c and "-g" in c and
                  "-O3" in c and "-ffp-contract=off" in c and "-fno-lto" in c for c in commands) and
                  profile in command and "src/workloads/WorkloadRealistic.cpp" in sources and
                  not warnings, "PGO stays on main/realistic code, native kernels unchanged: " + profile)
    config = ("x86_64-windows-msvc", "bin/test-work/msvc-plan", "x86_64_v3", True, "", False)
    with mock.patch.object(build_msvc, "discover", return_value=({}, {k: k for k in ("cl", "link", "rc")})), \
         mock.patch("scripts.build_msvc.subprocess.run", return_value=completed) as compile_msvc, \
         mock.patch.object(build, "set_pe_checksum"), mock.patch.object(build, "build_power_reader"):
        result = build_msvc.build(config, build)
        commands = [c.args[0] for c in compile_msvc.call_args_list]
        guard = next(c for c in commands if "src/core/CpuGuard.cpp" in c)
        wide = next(c for c in commands if "src/workloads/SynthKernelsX86.cpp" in c)
        check(result[0] and "/GL-" in guard and not any(c.startswith("/arch:") for c in guard) and
              "/arch:AVX2" in wide and "/GL-" in wide and "/fp:strict" in wide and
              not any("/arch:AVX512" in c for c in commands) and
              any("/entry:ShaderStressGuardedEntry" in c and "/pdbaltpath:ShaderStress.pdb" in c
                  for c in commands),
              "MSVC: baseline guard, one /arch:AVX2 for all objects (no AVX-512 COMDAT leak), strict FP")
        check(not result[3], "MSVC comparison build is never packaged")


def test_parallel_compile(b):
    """One clang++ call with every source compiled them one after another: the
    sanitizer builds took two minutes each on a single core."""
    sys.path.insert(0, PROJECT_ROOT) if PROJECT_ROOT not in sys.path else None
    import threading
    import build
    from scripts import build_msvc, compile_pool
    done = lambda command, **_: subprocess.CompletedProcess(command, 0, stdout=b"", stderr=command[-1].encode())

    # Both commands must be running before either may finish (a serial run
    # breaks the barrier); results keep the order of the commands.
    barrier = threading.Barrier(min(2, os.cpu_count() or 1))

    def meet(command, **_):
        barrier.wait(timeout=30)
        return done(command)

    with mock.patch("scripts.compile_pool.subprocess.run", side_effect=meet):
        try:
            names = [r.stderr for r in compile_pool.run_all([["cc", "a"], ["cc", "b"]], PROJECT_ROOT)]
        except threading.BrokenBarrierError:
            names = "ran one after another"
    check(names == [b"a", b"b"], "compile pool runs files in parallel and keeps their order", str(names))

    active, lock = [0], threading.Lock()

    def failing(command, **_):
        with lock:
            active[0] += 1
        try:
            if command[-1] in ("f1", "f2"):
                raise subprocess.CalledProcessError(1, command, stderr=command[-1].encode())
            return done(command)
        finally:
            with lock:
                active[0] -= 1

    with mock.patch("scripts.compile_pool.subprocess.run", side_effect=failing):
        try:
            compile_pool.run_all([["cc", n] for n in ("ok", "f1", "f2", *map(str, range(200)))], PROJECT_ROOT)
            failure = None
        except subprocess.CalledProcessError as e:
            failure = e
    check(failure is not None and failure.stderr in (b"f1", b"f2") and active[0] == 0,
          "compile pool reports a failed file and leaves no compiler running", repr(failure))

    try:
        compile_pool.object_names(["src/a/Same.cpp", "src/b/Same.cpp"], ".o")
        refused = False
    except ValueError:
        refused = True
    check(refused and len(compile_pool.object_names(build.SRC_FILES_WINDOWS, ".o")) == len(build.SRC_FILES_WINDOWS),
          "two sources that would share one object file are refused")

    # The LLVM target: one compiler per file with the link command's flags.
    config = ("x86_64-windows-gnu", "bin/test-work/llvm-plan", "x86_64_v3", True, "", False)
    with mock.patch("subprocess.run", side_effect=done) as calls, \
         mock.patch.object(build, "set_pe_checksum"), mock.patch.object(build, "build_power_reader"), \
         mock.patch.object(build, "build_windows_cli_launcher"), \
         mock.patch.object(build, "build_windows_resource", return_value="plan.res"):
        result = build.build_windows_target(config)
        commands = [c.args[0] for c in calls.call_args_list]
    sources = [[a for a in c if a.endswith(".cpp")] for c in commands]
    compiles = [c for c in commands if "-c" in c]
    link = next(c for c in commands if "-c" not in c)
    main = next(c for c in compiles if "src/workloads/Decompress.cpp" in c)
    shared = set(build.common_cxx_flags(config[1])) | {"-flto", "-g", "-march=x86-64-v3"}
    check(result[0] and all(len(s) == ("-c" in c) for s, c in zip(sources, commands)) and
          sorted(s[0] for s in sources if s) == sorted(build.SRC_FILES_WINDOWS),
          "LLVM target: every source compiled once, one compiler per file", str(result[3]))
    check(shared <= set(main) and shared <= set(link) and not compile_pool.LINK_ONLY & set(main) and
          compile_pool.LINK_ONLY <= set(link) and "plan.res" in link and
          [Path(a).stem for a in link if a.endswith(".o")] == [Path(s).stem for s in build.SRC_FILES_WINDOWS],
          "LLVM target: same flags for compile and link, objects linked in source order")
    check(not os.path.exists(os.path.join(PROJECT_ROOT, config[1], "obj")), "LLVM target: objects removed after linking")
    check("-Wl,--Xlink=-pdbaltpath:ShaderStress.pdb" in link, "LLVM target: the exe stores only the PDB's file name")

    def fail_link(command, **kw):
        if "-c" not in command:
            raise subprocess.CalledProcessError(1, command, stderr=b"error: link failed")
        return done(command)

    with mock.patch("subprocess.run", side_effect=fail_link), \
         mock.patch.object(build, "build_windows_resource", return_value="plan.res"):
        failed = build.build_windows_target(config)
    check(not failed[0] and not os.path.exists(os.path.join(PROJECT_ROOT, config[1], "obj")),
          "LLVM target: temporary objects are still removed when linking fails")
    msvc = _read("scripts/build_msvc.py")
    check('"/Z7"' in msvc and '"/Zi"' not in msvc and '"/Fd"' not in msvc,
          "MSVC: debug info per object (parallel compilers share no compile.pdb)")


def local_paths_in(data):
    """Number of local folder paths (this checkout or any Windows user folder) in a program."""
    data = data.lower()
    found = 0
    for encoding in ("ascii", "utf-16-le"):
        users = [f":{slash}users{slash}".encode(encoding) for slash in "\\/"]
        root = [PROJECT_ROOT.lower().replace("\\", slash).encode(encoding, "replace") for slash in "\\/"]
        found += sum(data.count(needle) for needle in {*users, *root})
    return found


def test_no_local_paths_in_programs(b):
    """The LLVM exes in the release archives named their PDB by its full path,
    including the Windows user name."""
    sys.path.insert(0, PROJECT_ROOT) if PROJECT_ROOT not in sys.path else None
    from scripts.build_options import select_configs
    check(local_paths_in(b"\0C:/Users/x/a.pdb\0") == 1 and local_paths_in("D:\\USERS\\x".encode("utf-16-le")) == 1 and
          local_paths_in(PROJECT_ROOT.encode(errors="replace")) >= 1 and local_paths_in(b"ShaderStress.pdb") == 0,
          "local path scan finds user folders and this checkout")
    names = ("ShaderStress.exe", "ShaderStress.com", "shaderstress", "lhm/PowerReader.exe")
    scanned, bad = 0, []
    for config in select_configs(["all"]):
        # Directory listing: "shaderstress" must not match ShaderStress.com on Windows.
        folder = Path(PROJECT_ROOT, config[1])
        for program in (folder / n for n in names):
            if program.parent.is_dir() and program.name in os.listdir(program.parent):
                scanned += 1
                if local_paths_in(program.read_bytes()):
                    bad.append(f"{folder.name}/{program.name}")
    check(scanned > 0 and not bad, "built programs contain no local user or project path",
          f"{scanned} scanned; " + ", ".join(bad))


def test_default_build_is_best_variant(b):
    """Promotion rule (user instruction 2026-10-06): build.py's defaults always
    compile the measured-best variant. Every accepted power setting lives in the
    default flag set / kernel-object flags / Workloads.h knob defaults, and no
    A/B-variant-only setting does. Comparison variants stay single-setting arms
    and get promoted into the defaults when they win (power-ledger)."""
    sys.path.insert(0, PROJECT_ROOT) if PROJECT_ROOT not in sys.path else None
    import build
    accepted = {"-O3", "-funroll-loops", "-fstrict-aliasing", "-fno-stack-protector",
                "-fomit-frame-pointer", "-fno-math-errno"}
    forbidden = {"-ffast-math", "-fno-strict-aliasing", "-fno-unroll-loops",
                 "-funroll-all-loops", "-mtune=znver3", "-force-vector-interleave=1",
                 "-DSHADERSTRESS_REALISTIC_V3", "-DSHADERSTRESS_REALISTIC_V5"}
    for out_dir in ("bin/x64-llvm", "bin/x64-llvm-v3", "bin/x64-zig", "bin/x64-zig-v3"):
        flags = set(build.common_cxx_flags(out_dir))
        check(accepted <= flags and not (flags & forbidden) and
              not any(f.startswith(("-mtune=", "-fprofile")) for f in flags),
              "default flags are the measured-best set: " + out_dir, " ".join(sorted(flags)))
    check(build.release_lto("bin/x64-llvm-v3") and build.release_lto("bin/x64-zig-v3") and
          not build.release_lto("bin/x64-llvm-v3-nolto") and
          not build.release_lto("bin/macos-x64", macos=True),
          "LTO on in defaults (P007b kept), off only for A/B arms and Apple targets")
    hdr = _read("src/workloads/Workloads.h")
    check(re.search(r"#define SYNTH_BUF_KIB 512\b", hdr) is not None and
          re.search(r"#define SYNTH_ROUNDS 1\b", hdr) is not None,
          "synthetic knob defaults are the measured winners (512 KiB x 1 round: P003/P011)")
    kernel = _read("src/workloads/SynthKernel.inc")
    check("SynthFarVector(j, kVecs)" in kernel,
          "P045 far-swap streaming fill is part of the default wide kernels")
    check(re.search(r"#if SK_W == 2\s.*?SynthFarGroup4\(j, kVecs\).*?#else", kernel, re.S) is not None,
          "P056 4-vector far stream is the default 128-bit fill (measured +2.9..3.4 W scalar)")


def test_kernel_codegen(b):
    """Static disassembly only. SLP used to pack the integer chains into vector
    registers, spilling ymm/zmm in the hot loop (and adding ymm integer work to
    the 128-bit kernel); each synthetic kernel must keep 8 explicit FMAs (wide
    kernels), its one 64-bit divide and no 256/512-bit stack traffic."""
    if not (IS_WINDOWS and arch_key() == "x64"):
        return
    sys.path.insert(0, PROJECT_ROOT) if PROJECT_ROOT not in sys.path else None
    from scripts import kernel_codegen
    tools = kernel_codegen.llvm_tools()
    if tools is None:
        print("  (skip kernel codegen audit: llvm-pdbutil/llvm-objdump not installed)")
        return
    checked = 0
    for build in kernel_codegen.DEFAULT_BUILDS:
        exe = os.path.join(PROJECT_ROOT, "bin", build, "ShaderStress.exe")
        if not (os.path.exists(exe) and os.path.exists(exe[:-4] + ".pdb")):
            continue
        report = kernel_codegen.analyze(Path(exe), tools)
        widest = {"SynthKernel128": "xmm", "SynthKernelAVX2": "ymm", "SynthKernelAVX512": "zmm"}
        for name, expect in widest.items():
            r = report.get(name)
            ok = (r is not None and not r["spills"] and r["div"] == 1 and r["widest"] == expect and
                  (name == "SynthKernel128" or r["fma"] == 8))
            check(ok, f"{build} {name}: explicit SIMD only, no wide spills",
                  str({k: v for k, v in (r or {}).items() if k != "spills"}) +
                  (" " + "; ".join(r["spills"][:3]) if r else ""))
        checked += 1
    check(checked > 0, "kernel codegen audit covered at least one built x64 binary")


def test_power_measurement(b):
    # Pure tooling tests (tests/power_tool_tests.py): no workload, no UAC elevation.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from power_tool_tests import run_power_tool_tests
    run_power_tool_tests(check)


LIGHTWEIGHT_TESTS = [
    test_build_comparisons,
    test_parallel_compile,
    test_no_local_paths_in_programs,
    test_default_build_is_best_variant,
    test_kernel_codegen,
    test_power_measurement,
    test_help,
    test_version,
    test_self_test,
    test_hash_roundtrip,
    test_invalid_args,
    test_invariant_realistic_unchanged,
    test_invariant_kernels_unitary_bounded,
    test_invariant_kernels_preemptible_and_strict_fp,
    test_invariant_aux_roles_on_pinned_workers,
    test_invariant_dynamic_patterns,
    test_invariant_paired_verification,
    test_invariant_event_driven_scheduler,
    test_invariant_ram_io_verified,
    test_invariant_build_sanitizer_and_symbols,
    test_invariant_lhm,
    test_lhm_hash_source,
    test_invariant_v5_hot_files_no_local_vectors,
    test_invariant_file_sizes,
    test_cpu_level_guard,
    test_invariant_repo_layout,
    test_debug_tool_discovery,
    test_security_tool_installer,
]


# ---------------------------------------------------------------------------
# Short, low-thread smoke runs (only with --stress)
# ---------------------------------------------------------------------------

def _repro(b, isa, complexity=100):
    return run(b, ["--repro", "42", str(complexity), "--isa", isa])


def test_repro_all_isas(b):
    for isa in ("scalar", "scalar-sim", "avx2", "avx512", "simd-mix"):
        ret, out, err = _repro(b, isa)
        check(ret == 0 and "re-run matches" in out and "Result: 0x" in out,
              f"--repro {isa} (run twice, compare)", out + err)


def _smoke(b, name, args, timeout=60):
    # Exercise realistic compute in the short mixed-mode runs. ISA-specific
    # regression coverage is provided by single-job and golden checksum tests.
    isa = [] if {"decompress", "storage", "--isa"} & set(args) else ["--isa", "scalar-sim"]
    ret, out, err = run(b, args + LIGHT + isa, timeout=timeout)
    ok = ret == 0 and re.search(r"Errors: 0 \(CPU 0, RAM 0, I/O 0\)", out) is not None
    check(ok, name, out + err)
    return out


def _smoke_mixed_io(b, name, args):
    """Mixed modes write the storage file next to their other work, within the run
    time. If the drive was too busy to finish it, the run says nothing about
    reads: repeat it once with far more time (normally costs nothing)."""
    ret, out, err = run(b, args + LIGHT + ["--isa", "scalar-sim"])
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    if ret == 0 and "pattern file written" not in log and "I/O disabled" not in log:
        print("  (drive busy: storage file not finished in time, repeating with 30 s)")
        args = list(args)
        args[args.index("--duration") + 1] = "30"
        return _smoke(b, name, args)
    check(ret == 0 and re.search(r"Errors: 0 \(CPU 0, RAM 0, I/O 0\)", out) is not None, name, out + err)
    return out


def test_smoke_steady(b):
    out = _smoke_mixed_io(b, "steady 3 s (2 threads, 64 MiB RAM, 16 MiB I/O)",
                          ["--mode", "steady", "--duration", "3"])
    check(re.search(r"Verified: [1-9]\d* job pairs", out) is not None and "I/O 0 B" not in out,
          "steady run verifies job pairs and I/O data", out)
    log = open(os.path.join(WORK_DIR, "ShaderStress.log"), encoding="utf-8", errors="replace").read()
    io = re.search(r"I/O streamer: stopped after ([1-9]\d*) verified reads .*?, ([1-9]\d*) rewrites .*?"
                   r"mismatches transient 0 / stale 0 / persistent 0.*?read sizes (.*?);", log)
    check(io is not None and "queue depth 16" in log and "64 KiB chunk rewrites" in log,
          "I/O streamer: mixed-size reads at queue depth 16, budgeted generation rewrites",
          "\n".join(l for l in log.splitlines() if "I/O" in l)[-1500:])
    if sys.platform == "win32":
        # Thousands of 4 KiB - 1 MiB reads: none overtakes another only if they run one at a time.
        check(re.search(r"completed ahead of an older request [1-9]", log) is not None,
              "I/O streamer: queued reads run in parallel",
              "\n".join(l for l in log.splitlines() if "stopped after" in l)[-900:])
    m = re.search(r"Decompression: 4\.0 MiB datasets in 16 LZH chunks .*?(\d+) far matches, 4/4 profiles", log)
    check(m is not None and int(m.group(1)) > 0 and re.search(r"[1-9]\d* decompression passes", out) is not None,
          "decompression: chunked LZH datasets with far matches and all profiles, passes verified",
          (m.group(0) if m else "no Decompression line") + " | " + out[-300:])
    check(re.search(r"decomp passes [1-9]\d* \(fixed corpus checks [1-9]\d*\)", log) is not None,
          "mixed modes also decode the fixed corpus", "\n".join(l for l in log.splitlines() if "Health" in l)[-600:])


def test_smoke_io_path_readonly(b):
    io_dir = os.path.join(WORK_DIR, "io-dir")
    os.makedirs(io_dir, exist_ok=True)
    _smoke_mixed_io(b, "steady 2 s with --io-path and --io-readonly",
                    ["--mode", "steady", "--duration", "2", "--no-ram", "--io-path", io_dir,
                     "--io-readonly", "--io-depth", "1"])
    log = open(os.path.join(WORK_DIR, "ShaderStress.log"), encoding="utf-8", errors="replace").read()
    check("[" + os.path.join(io_dir, "ShaderStress_io_") in log and "read-only (--io-readonly)" in log
          and "queue depth 1;" in log
          and re.search(r"stopped after [1-9]\d* verified reads .*?, 0 rewrites", log) is not None
          and not os.listdir(io_dir),
          "--io-path puts the I/O file in the chosen folder (deleted after); --io-readonly never rewrites",
          "\n".join(l for l in log.splitlines() if "I/O" in l)[-1500:])


def test_smoke_decompress_only(b):
    out = _smoke(b, "decode-only 2 s with two workers",
                 ["--mode", "decompress", "--duration", "2", "--decomp-seed", "24301"])
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    fixed = re.search(r"decode \d+\.\d+, verify \d+\.\d+ \((\d+) fixed corpus checks\)", out)
    check(re.search(r"Worker -> CPU order: \d+ \d+\s", log) and
          "RAM testers:" not in log and
          re.search(r"Verified: 0 job pairs, 0 golden checks, [1-9]\d* decompression passes, RAM 0 B, I/O 0 B", out) and
          fixed is not None and int(fixed.group(1)) >= 2,
          "decode-only mode schedules verified decoders with no compute or auxiliary work",
          out)
    out = _smoke(b, "decode-only on the first physical core",
                 ["--mode", "decompress", "--duration", "1", "--decomp-core", "1"])
    check(re.search(r"\([1-9]\d* fixed corpus checks\)", out) is not None,
          "explicit physical-core selection runs the fixed corpus check", out)


def test_smoke_storage_only(b):
    out = _smoke(b, "storage-only 2 s with two workers", ["--mode", "storage", "--duration", "2"])
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    stops = re.findall(r"compressed blocks unpacked ([1-9]\d*) .*?stored wrong 0, unpacked wrong 0\)", log)
    check(len(stops) == 2 and "I/O 0 B" not in out and "RAM testers:" not in log and
          re.search(r"Verified: 0 job pairs, 0 golden checks, [1-9]\d* decompression passes", out) is not None,
          "storage-only workers unpack and check compressed blocks read from the drive",
          out[-400:] + "\n".join(l for l in log.splitlines() if "stopped after" in l)[-1200:])
    # The run time starts after the files are written, however long the drive needs.
    def at(needle):
        return [(i, l) for i, l in enumerate(log.splitlines()) if needle in l]
    def ms(line):
        h, m, s, frac = re.match(r"\[(\d+):(\d+):(\d+)\.(\d+)\]", line).groups()
        return ((int(h) * 60 + int(m)) * 60 + int(s)) * 1000 + int(frac)
    written, start, end = at("pattern file written"), at("run time starts now, 2/2"), at("Max duration reached")
    check(len(written) == 2 and len(start) == len(end) == 1 and written[-1][0] < start[0][0] and
          (ms(end[0][1]) - ms(start[0][1])) % 86400000 >= 1900,
          "storage-only: writing the test files does not use up the run time",
          "\n".join(l[:120] for _, l in written + start + end))


def test_smoke_ram_slot(b):
    out = _smoke(b, "steady with --no-io (compute + RAM tester slot)",
                 ["--mode", "steady", "--duration", "2", "--no-io"])
    check("RAM 0 B" not in out and "I/O 0 B" in out and
          re.search(r"Verified: [1-9]\d* job pairs", out) is not None,
          "RAM tester runs on a worker slot next to compute", out)


def test_smoke_isolated_ram_compile(b):
    """GUI-only until now, so nothing ever ran them outside of it."""
    ret, out, err = run(b, ["--mode", "ram", "--duration", "2"] + LIGHT)
    check(ret == 0 and "RAM 0 B" not in out and "Verified: 0 job pairs, 0 golden checks, 0 decompression passes" in out and
          "I/O 0 B" in out and "Errors: 0 (" in out, "RAM-only 2 s (2 threads, 64 MiB)", out + err)
    # Too little for a tester per thread: every one of them gave up and nothing was tested.
    ret, out, err = run(b, ["--mode", "ram", "--duration", "2", "--threads", "2", "--ram-mb", "16", "--quiet"])
    check(ret == 0 and "RAM 0 B" not in out and "Coverage incomplete" not in out,
          "RAM-only with a small test size uses fewer testers", out + err)
    ret, out, err = run(b, ["--mode", "compile", "--duration", "2"] + LIGHT)
    check(ret == 0 and re.search(r"Verified: [1-9]\d* job pairs, \d+ golden checks, 0 decompression passes, RAM 0 B, I/O 0 B",
                                 out) and "Errors: 0 (" in out, "compiler-only 2 s (2 threads)", out + err)


def test_repro_on_cpu(b):
    ret, out, err = run(b, ["--repro", "1", "50", "--isa", "scalar", "--cpu", "0"])
    if IS_WINDOWS or sys.platform.startswith("linux"):
        check(ret == 0 and "On: CPU 0" in out, "--repro runs on the chosen CPU", out + err)
    ret, out, err = run(b, ["--repro", "1", "50", "--isa", "scalar", "--cpu", "60000"])
    check(ret == 3 and "not available" in err, "--repro on a CPU that does not exist -> exit 3", out + err)


def test_smoke_untested_storage(b):
    """A run whose storage test never worked used to end like a passed one."""
    if not IS_WINDOWS:
        return  # --io-path already refuses a folder without write access
    folder, user = os.path.join(WORK_DIR, "io-denied"), os.environ["USERNAME"]
    os.makedirs(folder, exist_ok=True)
    subprocess.run(["icacls", folder, "/deny", f"{user}:(WD,AD)"], capture_output=True, check=True)
    try:
        ret, out, err = run(b, ["--mode", "steady", "--duration", "2", "--no-ram", "--io-path", folder, "--isa", "scalar"] + LIGHT)
    finally:
        subprocess.run(["icacls", folder, "/remove:d", user], capture_output=True, check=True)
    check(ret == 3 and "Coverage incomplete: storage NOT tested (could not create " in out and "Errors: 0 (" in out,
          "a storage test that cannot work is named in the results -> exit 3", f"exit {ret}: " + out + err)


def test_smoke_whea_log_missing(b):
    """--stop-on-whea used to run to the end although it could not watch anything."""
    if not IS_WINDOWS:
        return
    ret, out, err = run(b, ["--mode", "steady", "--duration", "2", "--no-ram", "--no-io", "--isa", "scalar",
                            "--stop-on-whea", "--test-fault", "nolog"] + LIGHT)
    check(ret == 3 and "cannot read the hardware errors" in err and "Final Results" not in out,
          "--stop-on-whea without a readable event log does not start -> exit 3", f"exit {ret}: " + out + err)


def _interrupt(b, args, marker):
    """Starts a run, sends Ctrl+C (Windows: Ctrl+Break, handled alike) once the run
    record holds `marker`, returns the exit code and the output written by then."""
    journal, out_path = Path(WORK_DIR, "ShaderStress-running.txt"), Path(WORK_DIR, "interrupt-out.txt")
    journal.unlink(missing_ok=True)
    flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if IS_WINDOWS else {}
    with open(out_path, "wb") as out:
        p = subprocess.Popen([b, "--mode", "steady", "--duration", "30", "--no-ram", "--no-io", "--isa", "scalar"] + args + LIGHT,
                             cwd=WORK_DIR, stdout=out, stderr=out, **flags)
        try:
            while p.poll() is None and marker not in _read_journal(journal):
                time.sleep(0.05)
            p.send_signal(signal.CTRL_BREAK_EVENT if IS_WINDOWS else signal.SIGINT)
            code = p.wait(30)
            return code, out_path.read_text(errors="replace"), journal.exists()
        finally:
            if p.poll() is None:
                p.kill()


def test_smoke_interrupted(b):
    code, out, record = _interrupt(b, [], "errors=0")
    check(code == 130 and "Interrupted" in out and "Final Results" in out and not record,
          "Ctrl+C: results first, then exit code 130 (the launcher waits for the program)", f"exit {code}: {out}")
    code, out, _ = _interrupt(b, ["--test-fault", "wrong"], "errors=1")
    check(code == 5 and "Errors: 1 (" in out, "Ctrl+C after an error -> exit 5", f"exit {code}: {out}")
    # The start that the error message suggests must not delete the evidence.
    kept = Path(WORK_DIR, "ShaderStress-previous.log")
    kept.unlink(missing_ok=True)
    run(b, ["--repro", "1", "1", "--isa", "scalar"])
    run(b, ["--repro", "1", "1", "--isa", "scalar"])
    check(kept.exists() and "CPU ERROR" in kept.read_text(encoding="utf-8", errors="replace"),
          "the log of a run with errors survives later starts")


def test_smoke_dynamic(b):
    out = _smoke(b, "dynamic 3 s (2 threads)", ["--mode", "dynamic", "--duration", "3"])
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    check(re.search(r"RAM testers: 1 share 64\.0 MiB", log) is not None,
          "dynamic mode fixes the RAM testers and their memory at the start", out)
    if sys.platform == "win32":
        check(re.search(r"WHEA: (watching the Windows log|not available \()", log) is not None,
              "runs watch the Windows log for hardware errors (or say why not)", log[-1500:])


def test_smoke_frames(b):
    """The frame phase alone: packets cross cores, jobs are repeated by the next member."""
    phases = re.search(r"enum DynamicPhase \{(.*?)kDynamicPhaseCount", _read("src/engine/Scheduler.h"), re.S).group(1)
    number = 1 + re.findall(r"kPhase\w+", phases).index("kPhaseFrames")
    out = _smoke(b, "dynamic frame phase 3 s (2 threads)",
                 ["--mode", "dynamic", "--phase", str(number), "--duration", "3", "--isa", "auto"])
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"Core handoffs: (\d+) packets checked .*?, (\d+) jobs repeated", out)
    check(m is not None and int(m.group(1)) > 50 and int(m.group(2)) > 10 and
          f"phase {number}/" in log and "RAM 0 B, I/O 0 B" in out,
          "frame phase hands verified packets from core to core", out + log[-1200:])


def test_smoke_corecycle(b):
    out = _smoke(b, "corecycle 3 s (1 s dwell, fixed ISA)",
                 ["--mode", "corecycle", "--dwell", "1", "--duration", "3", "--isa", "scalar"])
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    check(re.search(r"[1-9]\d* golden checks", out) is not None and " 0 decompression passes" in out and
          "(fixed by user, constant)" in log,
          "corecycle runs frequent golden checks; an explicit ISA stays the only load", out)
    out = _smoke(b, "corecycle 4 s (2 s dwell, auto ISA)",
                 ["--mode", "corecycle", "--dwell", "2", "--duration", "4", "--isa", "auto"])
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    visits = re.findall(r"Core cycle core \d+ summary .*?jobs \+([1-9]\d*), .*?parks \+([1-9]\d*)", log)
    check("ISA auto: 2 windows per visit" in log and len(visits) >= 1,
          "corecycle on Auto adds bursts from idle to the constant load",
          "\n".join(l for l in log.splitlines() if "ore cycle" in l)[-1500:])
    check(re.search(r"Cross-core checks: [1-9]\d* jobs repeated on another core \(0 differed\)",
                    out) is not None,
          "corecycle repeats each core's jobs on the next core", out)


def test_smoke_injected_faults(b):
    """Faults that never show up as a compared result: the run must name the
    load and the job, stop by itself and leave a clear exit code."""
    base = ["--mode", "steady", "--duration", "20", "--no-ram", "--no-io", "--no-decompress"] + LIGHT
    log_path = Path(WORK_DIR, "ShaderStress.log")
    start = time.monotonic()
    ret, out, err = run(b, base + ["--stop-on-error", "--test-fault", "wrong", "--isa", "scalar"])
    log = log_path.read_text(encoding="utf-8", errors="replace")
    check(ret == 5 and "first error after " in out and "during Steady" in out and
          time.monotonic() - start < 15 and re.search(r"CPU ERROR: result mismatch .*\[during Steady", log),
          "a wrong result ends the run with --stop-on-error; time and load are reported", out + err)
    check(re.search(r"Error CPUs: CPU \d+ [^,]*, [^,]* x1\s*$", out, re.M) is not None,
          "--stop-on-error waits until the faulty CPU is known",
          out + "\n".join(l for l in log.splitlines() if "CPU ERROR" in l))
    # Without --stop-on-error the cores settle which of them was wrong.
    ret, out, err = run(b, ["--mode", "steady", "--duration", "2", "--no-ram", "--no-io", "--no-decompress"] + LIGHT +
                        ["--test-fault", "wrong", "--isa", "scalar"])
    log = log_path.read_text(encoding="utf-8", errors="replace")
    check(ret == 5 and "Errors: 1 (CPU 1," in out and re.search(r"Error CPUs: CPU \d+ [^,]*, [^,]* x1\s*$", out, re.M) and
          re.search(r"did not get its own result again -> suspect|matched the peer -> suspect", log),
          "a one-time wrong result is traced to its CPU by repeating the job",
          out + err + "\n".join(l for l in log.splitlines() if "CPU ERROR" in l))
    start = time.monotonic()
    ret, out, err = run(b, base + ["--stop-on-error", "--test-fault", "endless", "--isa", "scalar"])
    log = log_path.read_text(encoding="utf-8", errors="replace")
    check(ret == 5 and "has been in one job for" in log and "never stopped" not in out and time.monotonic() - start < 18,
          "a job that polls for a stop but never ends is reported", out + err + log[-1500:])
    start = time.monotonic()
    ret, out, err = run(b, base + ["--stop-on-error", "--test-fault", "hang", "--isa", "scalar"])
    log = log_path.read_text(encoding="utf-8", errors="replace")
    check(ret == 5 and "never stopped" in out and "made no progress for" in log and "left behind" in log and
          time.monotonic() - start < 18,
          "a job that never ends is reported and does not block the end of the run",
          out + err + log[-1500:])
    for old in glob.glob(os.path.join(WORK_DIR, "Crash_*")):
        shutil.rmtree(old, ignore_errors=True)
    # Both workers crash: the second one must not cut off the report of the first.
    ret, out, err = run(b, base + ["--test-fault", "crash", "--isa", "scalar"])
    reports = glob.glob(os.path.join(WORK_DIR, "Crash_*", "crash_info.txt"))
    info = Path(reports[0]).read_text(encoding="utf-8", errors="replace") if reports else err
    dump_ok = not IS_WINDOWS or (reports and os.path.getsize(reports[0].replace("crash_info.txt", "crash.dmp")) > 0)
    check(ret == (6 if IS_WINDOWS else 128 + 11) and "During: Steady" in info and "unstable CPU or RAM" in info and
          "--isa scalar" in info and dump_ok,
          "a crashed worker leaves a report with load, CPU, job and what it means",
          f"exit {ret}: " + out + err + info)
    check(err.count("[CRASH]") == 1 and len(reports) == (1 if IS_WINDOWS else 0) and "Results" not in out,
          "workers crashing together leave one report; the normal end does not overtake it", out + err)
    journal = Path(WORK_DIR, "ShaderStress-running.txt")
    check(not journal.exists(), "stopped and crashed runs leave no unfinished-run record")


def _read_journal(path):
    """Content of a live journal. On Windows its owner may delete it, so the
    reader has to share that right; Python's open() does not."""
    if not IS_WINDOWS:
        return path.read_bytes().decode(errors="replace") if path.exists() else ""
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                              wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k.CreateFileW(str(path), 0x80000000, 7, None, 3, 0, None)  # read; share all; existing
    if h in (None, ctypes.c_void_p(-1).value):
        return ""
    buf, done = ctypes.create_string_buffer(512), wintypes.DWORD()
    k.ReadFile(h, buf, 512, ctypes.byref(done), None)
    k.CloseHandle(h)
    return buf.raw[:done.value].decode(errors="replace")


def test_smoke_unfinished_run(b):
    """A run ended from outside (freeze, reboot, kill) is reported at the next start."""
    exe = os.path.join(os.path.dirname(b), "ShaderStress.exe") if IS_WINDOWS else b
    journal = Path(WORK_DIR, "ShaderStress-running.txt")
    env = dict(os.environ, SHADERSTRESS_CLI_LAUNCHER="1")
    # The run ends by itself after 30 s, which bounds the wait. The injected error
    # has to reach the record although the load never changes in this mode.
    p = subprocess.Popen([exe, "--mode", "steady", "--duration", "30", "--no-ram", "--no-io", "--isa", "scalar",
                          "--test-fault", "wrong"] +
                         LIGHT, cwd=WORK_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    record, second_log = "", Path(WORK_DIR, "ShaderStress-second.log")
    second_log.unlink(missing_ok=True)
    try:
        while p.poll() is None and "\nerrors=1\n" not in record:  # readiness signal: the record itself
            time.sleep(0.05)
            record = _read_journal(journal)
        _, other, _ = run(b, ["--repro", "1", "1", "--isa", "scalar"])
        run(b, ["--repro", "1", "1", "--isa", "scalar"])
    finally:
        p.kill()
        p.wait()
    check("\nerrors=1\n" in record, "the record of a constant load follows the error count", record)
    check("never stopped" not in other, "a running instance is not mistaken for an unfinished run", other)
    log = Path(WORK_DIR, "ShaderStress.log").read_text(encoding="utf-8", errors="replace")
    second = second_log.read_text(encoding="utf-8", errors="replace")
    check("Repro Mode" in second and "Repro Mode" not in log and "Session Start" in log and "Worker pool: started" in log,
          "a start next to a running test leaves its log alone", log[-600:] + second[:600])
    check(second.count("Repro Mode") == 2, "the second log keeps what earlier starts wrote", second)
    ret, out, _ = run(b, ["--repro", "1", "1", "--isa", "scalar"])
    check(ret == 0 and "last run was never stopped: the program ended" in out and "during: Steady" in out and
          "(errors by then: 1)" in out and
          not journal.exists() and Path(WORK_DIR, "ShaderStress-previous.log").exists(),
          "a killed run is reported once at the next start and its log is kept", out)
    journal.write_bytes(record.encode())  # left behind again, several instances started at the same moment
    with ThreadPoolExecutor(4) as pool:
        outs = list(pool.map(lambda _: run(b, ["--repro", "1", "1", "--isa", "scalar"]), range(4)))
    told = sum("last run was never stopped" in out for _, out, _ in outs)
    check(told == 1 and not journal.exists() and all(ret == 0 for ret, _, _ in outs),
          "only one of several simultaneous starts reports an unfinished run", f"{told} reports")


def test_smoke_no_ram_no_io(b):
    out = _smoke(b, "steady with --no-ram --no-io", ["--mode", "steady", "--duration", "2",
                                                     "--no-ram", "--no-io"])
    check("RAM 0 B, I/O 0 B" in out, "--no-ram/--no-io honoured", out)


def test_smoke_compute_only(b):
    out = _smoke(b, "steady compute-only (--no-decompress --no-ram --no-io)",
                 ["--mode", "steady", "--duration", "2", "--no-ram", "--no-io", "--no-decompress"])
    check(" 0 decompression passes" in out and re.search(r"Verified: [1-9]", out) is not None,
          "--no-decompress turns decompressors into compute workers", out)


def _result_proof():
    sys.path.insert(0, os.path.join(PROJECT_ROOT, "scripts"))
    import result_proof
    return result_proof


def _leaks_identity(text):
    """True if text contains this machine's user, host or home-directory name."""
    names = {os.environ.get(k, "") for k in ("USERNAME", "USER", "COMPUTERNAME", "HOSTNAME")}
    names.add(os.path.basename(os.path.expanduser("~")))
    names.add(platform.node())
    text = text.lower()
    return any(len(n) >= 3 and n.lower() in text for n in names)


def _bench_result(b, challenge, threads="2", window="2"):
    path = os.path.join(WORK_DIR, "ShaderStress-result.json")
    if os.path.exists(path):
        os.remove(path)
    args = ["--mode", "benchmark", "--bench-window", window, "--threads", threads, "--quiet"]
    if challenge:
        args += ["--challenge", challenge]
    ret, out, err = run(b, args)
    data = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    return ret, out + err, data


def test_smoke_benchmark_proof(b):
    rp = _result_proof()
    ret, out, data = _bench_result(b, "smoke-proof-1")
    ok = (ret == 0 and data is not None and "Online Score:" in out and
          "Result File: ShaderStress-result.json" in out)
    check(ok, "benchmark window 2 s (2 threads) writes a result file", out)
    if not ok:
        return
    p, bench = data["proof"], data["benchmark"]
    summary = json.dumps({k: v for k, v in p.items() if k != "openings"})[:600]
    check(bench["complete"] is False and bench["workload"] == "scalar-sim" and
          p["challenge"] == "smoke-proof-1" and p["problem"] is None and p["threads"] == 2 and
          len(p["holes"]) <= 2 and bench["jobs"] > 0 and len(p["openings"]) == 256 and
          data["formatVersion"] == 2 and isinstance(p["workloadRev"], int) and p["workloadRev"] >= 1 and
          data["app"]["simModel"] == "v5" and not _leaks_identity(json.dumps(data)),
          "result file: incomplete scalar-sim window, challenge, usable proof, 256 openings",
          summary)
    ret, vout, _ = run(b, ["--verify", bench["hash"]])
    check(bench["hash"].startswith("SS4-") and ret == 0 and
          "Online score: %.2f jobs/s" % bench["onlineScore"] in vout and
          "Window: incomplete | Challenge: yes" in vout,
          "result hash is SS4 and decodes to the file's online score and flags",
          bench["hash"] + " " + vout)
    check(p["runSeed"] == "%016x" % rp.run_seed_from_challenge("smoke-proof-1"),
          "run seed is derived from the challenge (C++ and Python agree)", summary)
    problem, recompute = rp.check_result(data)
    check(problem is None and len(recompute) > 0,
          "python reference accepts the C++ commitment, sample positions and Merkle paths",
          str(problem))
    log = open(os.path.join(WORK_DIR, "ShaderStress.log"), encoding="utf-8", errors="replace").read()
    check(re.search(r"Proof: \d+ jobs \(\d+ issued, \d+ unfinished\).*proof OK", log) and
          "Job stream: run seed 0x" + p["runSeed"] + " (from benchmark challenge)" in log,
          "log records the run seed origin and a one-line proof summary", log[-800:])
    # Exact window (steady-clock deadline): the score divides by the window,
    # not by whatever whole second a 250 ms watchdog poll saw.
    check(abs(float(bench["durationSec"]) - 2.0) < 1e-9 and
          "Benchmark window: 2 s on the steady clock" in log,
          "benchmark window is exact (2.000 s deadline on the steady clock)",
          str(bench["durationSec"]))

    first_done = next(i for i, o in enumerate(p["openings"]) if o["done"])

    def flip_result(d):
        o = d["proof"]["openings"][first_done]
        o["result"] = "%016x" % (int(o["result"], 16) ^ 1)

    def inflate_jobs(d):
        d["proof"]["jobs"] += 100
        d["benchmark"]["jobs"] += 100

    def drop_hole(d):
        d["proof"]["holes"] = d["proof"]["holes"][:-1] if d["proof"]["holes"] else [0]

    def other_challenge(d):
        d["proof"]["challenge"] = "smoke-proof-2"

    def own_randomness(d):
        d["proof"]["randomness"]["value"] = "00" * 32

    def bench_jobs(d):
        d["benchmark"]["jobs"] += 1

    def other_revision(d):
        d["proof"]["workloadRev"] += 1

    for name, mutate in (("changed job result", flip_result), ("inflated job count", inflate_jobs),
                         ("altered unfinished-job list", drop_hole),
                         ("swapped challenge", other_challenge),
                         ("self-chosen randomness", own_randomness),
                         ("benchmark.jobs above the proof", bench_jobs),
                         ("changed workload revision", other_revision)):
        d = json.loads(json.dumps(data))
        mutate(d)
        problem, _ = rp.check_result(d)
        check(problem is not None, f"python reference rejects a {name}", "accepted")


def _forge(rp, template, result_of):
    """A structurally consistent result file whose job results come from result_of(seq)."""
    d = json.loads(json.dumps(template))
    p = d["proof"]
    jobs, holes = p["jobs"], set(p["holes"])

    def result(seq):
        return 0 if seq in holes else result_of(seq)

    levels = rp.build_tree([rp.leaf_hash(s, s not in holes, result(s)) for s in range(jobs)])
    root = levels[-1][0]
    commitment = rp.commitment_digest(int(p["runSeed"], 16), p["workload"], p["workloadRev"],
                                      p["threads"], jobs, p["holes"], root)
    randomness = rp.local_randomness(commitment)
    p["root"], p["commitment"] = root.hex(), commitment.hex()
    p["randomness"] = {"source": "local", "value": randomness.hex()}
    p["openings"] = [{"seq": s, "done": s not in holes, "result": "%016x" % result(s),
                      "path": [h.hex() for h in rp.open_path(levels, s)]}
                     for s in rp.sample_indices(randomness, jobs)]
    return d


def _write_work(name, data):
    with open(os.path.join(WORK_DIR, name), "w", encoding="utf-8") as f:
        json.dump(data, f)


def test_smoke_verify_result(b):
    rp = _result_proof()
    ret, out, data = _bench_result(b, "smoke-verify-1")
    check(data is not None, "benchmark window for --verify-result", out)
    if data is None:
        return
    ret, out, err = run(b, ["--verify-result", "ShaderStress-result.json", "--threads", "2"],
                        timeout=180)
    check(ret == 0 and "=== PROOF OK ===" in out and "not eligible" in out and
          "shortened window" in out and "local randomness" in out,
          "--verify-result recomputes the sampled jobs of an honest run (not leaderboard-eligible)",
          out + err)
    log = open(os.path.join(WORK_DIR, "ShaderStress.log"), encoding="utf-8", errors="replace").read()
    check(re.search(r"Verify result: proof OK \(\d+ jobs recomputed\)", log) is not None,
          "--verify-result logs its verdict and recompute count", log[-600:])

    forged = _forge(rp, data, lambda s: (s * 0x9E3779B97F4A7C15 + 1) & 0xFFFFFFFFFFFFFFFF)
    check(rp.check_result(forged)[0] is None,
          "fabricated job results with a fresh tree pass the structural checks (python)")
    _write_work("forged-result.json", forged)
    ret, out, err = run(b, ["--verify-result", "forged-result.json", "--threads", "2"], timeout=180)
    check(ret == 4 and "does not match the recomputed job" in out,
          "--verify-result rejects fabricated job results by recomputing them", out + err)

    tampered = json.loads(json.dumps(data))
    o = next(o for o in tampered["proof"]["openings"] if o["done"])
    o["result"] = "%016x" % (int(o["result"], 16) ^ 1)
    _write_work("tampered-result.json", tampered)
    ret, out, err = run(b, ["--verify-result", "tampered-result.json"], timeout=180)
    check(ret == 4 and "Merkle path" in out, "--verify-result rejects an edited job result", out + err)

    server = json.loads(json.dumps(data))
    server["proof"]["randomness"]["source"] = "server"
    _write_work("server-result.json", server)
    ret, out, err = run(b, ["--verify-result", "server-result.json"])
    check(ret == 4 and "cannot be checked offline" in out,
          "--verify-result refuses randomness it cannot check", out + err)

    # A self-consistent file from another benchmark workload revision: its jobs
    # are not this build's jobs, so it is refused before any recompute.
    other = json.loads(json.dumps(data))
    other["proof"]["workloadRev"] += 1
    other = _forge(rp, other, lambda s: 1)
    _write_work("other-rev-result.json", other)
    ret, out, err = run(b, ["--verify-result", "other-rev-result.json"])
    check(rp.check_result(other)[0] is None and ret == 4 and "workload revision" in out,
          "--verify-result refuses a result of another benchmark workload revision", out + err)

    _write_work("garbage-result.json", {"format": "something-else"})
    ret, out, err = run(b, ["--verify-result", "garbage-result.json"])
    check(ret == 4 and "not a ShaderStress result file" in out,
          "--verify-result rejects foreign JSON", out + err)


def test_smoke_power_window_writes_no_result(b):
    path = os.path.join(WORK_DIR, "ShaderStress-result.json")
    if os.path.exists(path):
        os.remove(path)
    ret, out, err = run(b, ["--mode", "benchmark", "--power-window", "1", "--threads", "1",
                            "--quiet"])
    check(ret == 0 and not os.path.exists(path) and "Online Score" not in out,
          "power window produces no result file or online score", out + err)


def golden_checksums(b):
    result = {}
    for isa in ("scalar", "scalar-sim", "avx2", "simd-mix"):
        ret, out, _ = _repro(b, isa, 1000)
        m = re.search(r"Result: (0x[0-9a-f]{16})", out)
        result[isa] = m.group(1) if ret == 0 and m else f"fail:{ret}"
    return result


def record_golden_values(b):
    data = {}
    if os.path.exists(GOLDEN_FILE):
        with open(GOLDEN_FILE) as f:
            data = json.load(f)
    data.setdefault("checksums", {})[arch_key()] = golden_checksums(b)
    data["seed"], data["complexity"] = 42, 1000
    data.pop("workloads", None)
    with open(GOLDEN_FILE, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    print(f"  [INFO] Golden checksums saved to {GOLDEN_FILE}: {data['checksums'][arch_key()]}")


def verify_golden_values(b):
    """Kernel results are bit-exact IEEE across builds of one architecture; a
    change means the kernel (or codegen semantics) changed."""
    if not os.path.exists(GOLDEN_FILE):
        print("  [SKIP] golden checksums (no baseline file)")
        return
    with open(GOLDEN_FILE) as f:
        expected = json.load(f).get("checksums", {}).get(arch_key())
    if not expected:
        print(f"  [SKIP] golden checksums (no baseline for {arch_key()})")
        return
    actual = golden_checksums(b)
    for isa, value in expected.items():
        check(actual.get(isa) == value, f"golden checksum {isa}", f"expected {value} got {actual.get(isa)}")


def verify_comparison_builds():
    """Explicit-only comparison builds that change the workload (the pinned
    realistic V3 sim in `x64-zig-v3-simv3`) keep their own golden values."""
    if not os.path.exists(GOLDEN_FILE):
        return
    with open(GOLDEN_FILE) as f:
        builds = json.load(f).get("comparison_builds", {})
    for variant, expected in builds.items():
        candidate = os.path.join(PROJECT_ROOT, "bin", variant, EXE)
        if not os.path.exists(candidate):
            print(f"  [SKIP] {variant} golden checksums (python build.py {variant})")
            continue
        for isa, value in expected.items():
            ret, out, _ = _repro(candidate, isa, 1000)
            m = re.search(r"Result: (0x[0-9a-f]{16})", out)
            actual = m.group(1) if ret == 0 and m else f"fail:{ret}"
            check(actual == value, f"{variant} golden checksum {isa}", f"expected {value} got {actual}")


STRESS_TESTS = [
    test_repro_all_isas,
    test_smoke_steady,
    test_smoke_decompress_only, test_smoke_storage_only,
    test_smoke_ram_slot,
    test_smoke_io_path_readonly,
    test_smoke_isolated_ram_compile,
    test_repro_on_cpu,
    test_smoke_untested_storage,
    test_smoke_whea_log_missing,
    test_smoke_interrupted,
    test_smoke_dynamic,
    test_smoke_frames,
    test_smoke_corecycle,
    test_smoke_injected_faults,
    test_smoke_unfinished_run,
    test_smoke_no_ram_no_io,
    test_smoke_compute_only,
    test_smoke_benchmark_proof,
    test_smoke_verify_result,
    test_smoke_power_window_writes_no_result,
]


# ---------------------------------------------------------------------------
# Sanitizer builds (only with --sanitize)
# ---------------------------------------------------------------------------

def build_with_sanitizer(mode):
    target = "win-baseline" if IS_WINDOWS else "native"
    print(f"  [BUILD] python build.py --sanitize={mode} {target}")
    r = subprocess.run([sys.executable, "build.py", f"--sanitize={mode}", target],
                       capture_output=True, timeout=900, cwd=PROJECT_ROOT)
    out = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
    suffix = {"undefined": "-ubsan", "address": "-asan"}[mode]
    pattern = os.path.join(PROJECT_ROOT, "bin", f"*{suffix}", EXE)
    found = glob.glob(pattern)
    check(r.returncode == 0 and bool(found), f"sanitizer build ({mode})", out[-1500:])
    return found[0] if found else None


def run_sanitized_suite(b, label):
    ret, out, err = run(b, ["--self-test"], timeout=600)
    check(ret == 0 and "ALL PASSED" in out, f"{label}: --self-test", out[-1500:] + err[-1500:])
    ret, out, err = run(b, ["--hash-roundtrip"])
    check(ret == 0 and "roundtrip OK" in out, f"{label}: --hash-roundtrip", err)
    for isa in ("scalar", "scalar-sim", "avx2", "simd-mix"):
        ret, out, err = run(b, ["--repro", "7", "20", "--isa", isa, "--quiet"], timeout=300)
        check(ret == 0, f"{label}: --repro {isa}", out + err)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def run_group(tests, binary, timings):
    for fn in tests:
        start = time.monotonic()
        try:
            fn(binary)
        except Exception as e:
            check(False, fn.__name__, repr(e))
        timings.append((time.monotonic() - start, fn.__name__))


def finish(started, timings):
    """Result, total time and the slowest tests (where the time goes)."""
    slowest = ", ".join(f"{n} {t:.0f} s" for t, n in sorted(timings, reverse=True)[:5] if t >= 1)
    if slowest:
        print(f"\nSlowest: {slowest}")
    print(f"\n{'=' * 50}\nPassed: {PASS} / {PASS + FAIL} in {time.monotonic() - started:.0f} s\n{'=' * 50}")
    return 0 if FAIL == 0 else 1


def main():
    global PASS, FAIL
    args = sys.argv[1:]
    started, timings = time.monotonic(), []
    only = None
    if "--only" in args:
        i = args.index("--only")
        only = args[i + 1].lower() if i + 1 < len(args) else ""
        if not only or only.startswith("--"):
            print("ERROR: --only needs a part of a test function name")
            return 1
    binary = None
    if "--bin" in args:
        i = args.index("--bin")
        if i + 1 < len(args):
            binary = args[i + 1]
    binary = binary or find_binary()
    if binary:
        binary = os.path.abspath(binary)
    if not binary or not os.path.exists(binary):
        print("ERROR: Could not find ShaderStress binary. Build first: python build.py native")
        return 1
    run_stress = "--stress" in args
    print(f"Binary: {binary}")
    if only:  # quick check while working; never replaces the full run before a commit
        picked = [fn for fn in LIGHTWEIGHT_TESTS + STRESS_TESTS if only in fn.__name__.lower()]
        if not picked:
            print(f"ERROR: no test function name contains '{only}'")
            return 1
        run_group(picked, binary, timings)
        return finish(started, timings)

    print(f"\n--- Lightweight tests ---")
    run_group(LIGHTWEIGHT_TESTS, binary, timings)

    if run_stress:
        print(f"\n--- Smoke runs (low thread count, seconds) ---")
        run_group(STRESS_TESTS, binary, timings)
        print(f"\n--- Golden checksums ---")
        if "--record-golden" in args:
            record_golden_values(binary)
        else:
            verify_golden_values(binary)
            if IS_WINDOWS and arch_key() == "x64" and host_has(40):
                for variant in ("x64-llvm-v3", "x64-zig-v3", "x64-msvc-v3"):
                    candidate = os.path.join(PROJECT_ROOT, "bin", variant, EXE)
                    if os.path.exists(candidate) and os.path.abspath(candidate) != os.path.abspath(binary):
                        print(f"\n--- Compiler comparison: {variant} ---")
                        test_self_test(candidate)
                        verify_golden_values(candidate)
                print(f"\n--- Comparison builds ---")
                verify_comparison_builds()
    else:
        print(f"\n  (use --stress to also run short smoke runs)")

    if "--sanitize" in args:
        print(f"\n--- Sanitizer builds ---")
        for mode, label in (("undefined", "UBSan"), ("address", "ASan")):
            start = time.monotonic()
            san = build_with_sanitizer(mode)
            if san:
                run_sanitized_suite(san, label)
            timings.append((time.monotonic() - start, f"{label} build + run"))

    return finish(started, timings)


if __name__ == "__main__":
    sys.exit(main())
