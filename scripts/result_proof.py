"""Independent reference implementation of the ShaderStress result-file proof.

Checks everything except recomputing jobs: commitment digest, shape rules,
sample positions, Merkle openings and the declared holes. The leaderboard
verifier pairs this with `ShaderStress.com --verify-result` (which recomputes
the sampled jobs). Mirrors src/engine/WorkProof.cpp; see
llm-wiki/online-leaderboard.md.

Usage: python scripts/result_proof.py <ShaderStress-result.json>
"""
import hashlib
import json
import struct
import sys

PROOF_FORMAT = 2  # 2: the commitment binds the benchmark workload revision
PROOF_SAMPLES = 256
HOLE_WINDOW_PER_THREAD = 128
MAX_THREADS = 4096

DOM_LEAF, DOM_NODE, DOM_PAD, DOM_COMMIT, DOM_SAMPLE, DOM_SEED, DOM_LOCAL = range(7)


def _tagged(domain, tag):
    h = hashlib.sha256()
    h.update(bytes([domain]) + tag)
    return h


def _u64(v):
    return struct.pack("<Q", v)


def run_seed_from_challenge(challenge):
    h = _tagged(DOM_SEED, b"SSRS")
    h.update(challenge.encode("ascii"))
    seed = struct.unpack("<Q", h.digest()[:8])[0]
    return seed or 0x9E3779B97F4A7C15


def leaf_hash(seq, done, result):
    h = _tagged(DOM_LEAF, b"SSPL")
    h.update(_u64(seq) + bytes([1 if done else 0]) + _u64(result if done else 0))
    return h.digest()


def node_hash(left, right):
    h = _tagged(DOM_NODE, b"SSPN")
    h.update(left + right)
    return h.digest()


def pad_hash():
    return _tagged(DOM_PAD, b"SSPP").digest()


def build_tree(leaf_hashes):
    """Merkle levels (leaves first) padded to a power of two, as ProofTree::Build."""
    n = 1
    while n < len(leaf_hashes):
        n <<= 1
    levels = [list(leaf_hashes) + [pad_hash()] * (n - len(leaf_hashes))]
    while len(levels[-1]) > 1:
        below = levels[-1]
        levels.append([node_hash(below[i], below[i + 1]) for i in range(0, len(below), 2)])
    return levels


def open_path(levels, index):
    path = []
    for level in levels[:-1]:
        path.append(level[index ^ 1])
        index >>= 1
    return path


def path_length(jobs):
    n, depth = 1, 0
    while n < jobs:
        n <<= 1
        depth += 1
    return depth


def commitment_digest(run_seed, workload, workload_rev, threads, jobs, holes, root):
    h = _tagged(DOM_COMMIT, b"SSPC")
    for v in (PROOF_FORMAT, run_seed, workload, workload_rev, threads, jobs, len(holes), *holes):
        h.update(_u64(v))
    h.update(root)
    return h.digest()


def sample_indices(randomness, jobs, count=PROOF_SAMPLES):
    out = []
    for j in range(count):
        h = _tagged(DOM_SAMPLE, b"SSPS")
        h.update(randomness + _u64(j))
        out.append(struct.unpack("<Q", h.digest()[:8])[0] % jobs)
    return out


def local_randomness(commitment):
    h = _tagged(DOM_LOCAL, b"SSLR")
    h.update(commitment)
    return h.digest()


def shape_problem(jobs, threads, holes):
    if jobs == 0:
        return "no jobs"
    if not 1 <= threads <= MAX_THREADS:
        return f"thread count {threads} out of range"
    if len(holes) > threads:
        return f"{len(holes)} unfinished jobs exceed {threads} threads"
    window = min(jobs, HOLE_WINDOW_PER_THREAD * threads)
    for i, hole in enumerate(holes):
        if i and hole <= holes[i - 1]:
            return "unfinished jobs not strictly ascending"
        if hole >= jobs:
            return f"unfinished job {hole} beyond job count"
        if hole < jobs - window:
            return f"unfinished job {hole} older than the last {window} jobs"
    return None


def check_result(data):
    """Returns (problem or None, openings to recompute as [(seq, result)])."""
    if data.get("format") != "shaderstress-result" or data.get("formatVersion") != PROOF_FORMAT:
        return "not a supported result file", []
    p = data["proof"]
    run_seed = int(p["runSeed"], 16)
    if p["challenge"] is not None and run_seed_from_challenge(p["challenge"]) != run_seed:
        return "run seed is not derived from the challenge", []
    holes = list(p["holes"])
    root = bytes.fromhex(p["root"])
    jobs, threads = p["jobs"], p["threads"]
    if run_seed == 0:
        return "run seed is 0", []
    workload_rev = p.get("workloadRev")
    if not isinstance(workload_rev, int) or workload_rev <= 0:
        return "no benchmark workload revision", []
    problem = shape_problem(jobs, threads, holes)
    if problem:
        return problem, []
    commitment = commitment_digest(run_seed, p["workload"], workload_rev, threads, jobs, holes, root)
    if commitment.hex() != p["commitment"]:
        return "commitment does not match the proof fields", []
    if data["benchmark"]["jobs"] != jobs - len(holes):
        return "benchmark.jobs differs from the proof", []
    randomness = bytes.fromhex(p["randomness"]["value"])
    if p["randomness"]["source"] == "local" and randomness != local_randomness(commitment):
        return "local randomness is not derived from the commitment", []
    indices = sample_indices(randomness, jobs)
    openings = p["openings"]
    if len(openings) != len(indices):
        return f"expected {len(indices)} openings, got {len(openings)}", []
    hole_set = set(holes)
    depth = path_length(jobs)
    recompute = []
    for j, (want, o) in enumerate(zip(indices, openings)):
        seq, done, result = o["seq"], o["done"], int(o["result"], 16)
        if seq != want:
            return f"sample {j}: opened job {seq} instead of {want}", []
        if len(o["path"]) != depth or (not done and result != 0):
            return f"sample {j}: malformed opening", []
        cur, index = leaf_hash(seq, done, result), seq
        for sibling in o["path"]:
            s = bytes.fromhex(sibling)
            cur = node_hash(s, cur) if index & 1 else node_hash(cur, s)
            index >>= 1
        if cur != root:
            return f"sample {j}: Merkle path does not match the committed root", []
        if (seq in hole_set) == done:
            return f"sample {j}: hole flag does not match the declared holes", []
        if done:
            recompute.append((seq, result))
    return None, recompute


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1])
        return 2
    with open(argv[1], encoding="utf-8") as f:
        data = json.load(f)
    problem, recompute = check_result(data)
    if problem:
        print(f"INVALID: {problem}")
        return 4
    print(f"Proof structure OK: {len(set(s for s, _ in recompute))} distinct jobs to recompute")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
