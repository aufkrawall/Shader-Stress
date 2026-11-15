// WorkProof.h - Verifiable benchmark work: a Merkle commitment over every job
// result of a run, opened at randomly sampled job numbers.
//
// Every benchmark job is fully determined by (run seed, sequence number), so a
// verifier holding the same binary can recompute any job. At the end of a run
// the client commits to all results (root + job count + unfinished jobs); the
// verifier then picks sample positions from randomness the client could not
// know when committing, and recomputes the opened jobs. Faking a fraction f
// of the claimed jobs passes kProofSamples checks with probability (1-f)^256.
// Protocol and threat model: llm-wiki/online-leaderboard.md.
#pragma once
#include "core/Sha256.h"
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

// 2 (2026-11-15): the commitment binds the benchmark workload revision.
constexpr uint32_t kProofFormat = 2;
constexpr int kProofSamples = 256;
// An unfinished job at the cut must be among the last kProofHoleWindowPerThread
// x threads sequence numbers: a job that old cannot still be running honestly,
// and the bound keeps a client from dropping the most expensive jobs of a run.
constexpr uint64_t kProofHoleWindowPerThread = 128;
constexpr uint32_t kProofMaxThreads = 4096;

// Run seed derived from a server challenge token (any non-empty string).
uint64_t RunSeedFromChallenge(const std::string &challenge);

struct ProofLeaf {
  uint64_t seq = 0;
  bool done = false;   // false: handed out but unfinished at the cut (a hole)
  uint64_t result = 0; // job checksum; 0 for holes
};
Sha256Digest ProofLeafHash(const ProofLeaf &leaf);
Sha256Digest ProofNodeHash(const Sha256Digest &left, const Sha256Digest &right);

// Merkle tree over job sequence numbers 0..jobs-1, padded to a power of two.
class ProofTree {
public:
  // done[i] != 0: job i finished with results[i]. Both vectors have `jobs` entries.
  void Build(const std::vector<uint64_t> &results, const std::vector<uint8_t> &done);
  uint64_t Jobs() const { return jobs_; }
  const Sha256Digest &Root() const { return levels_.back()[0]; }
  ProofLeaf Leaf(uint64_t index) const;
  // Sibling hashes from the leaf level up (log2(padded size) entries).
  std::vector<Sha256Digest> Path(uint64_t index) const;

private:
  uint64_t jobs_ = 0;
  std::vector<uint64_t> results_;
  std::vector<uint8_t> done_;
  std::vector<std::vector<Sha256Digest>> levels_;
};

struct ProofCommitment {
  uint64_t runSeed = 0;
  uint32_t workload = 0; // WorkloadType of every recorded job
  uint32_t workloadRev = 0; // benchmark workload revision (kBenchWorkloadRev; 0 invalid)
  uint32_t threads = 0;  // compute workers (bounds the holes)
  uint64_t jobs = 0;     // sequence numbers handed out before the cut
  std::vector<uint64_t> holes; // ascending; handed out but unfinished at the cut
  Sha256Digest treeRoot;
  uint64_t Completed() const { return jobs - holes.size(); }
};
// Binds every commitment field (format version included).
Sha256Digest CommitmentDigest(const ProofCommitment &c);
// Empty when the job count and holes satisfy the protocol, else the reason.
std::string CheckProofShape(const ProofCommitment &c);

// Sample positions (with repetition) from verifier randomness.
std::vector<uint64_t> ProofSampleIndices(const Sha256Digest &randomness, uint64_t jobs,
                                         int count);
// Offline randomness (hash of the commitment). Lets a local result file be
// checked end to end, but a client can grind it: never valid for the leaderboard.
Sha256Digest LocalProofRandomness(const Sha256Digest &commitmentDigest);

struct ProofOpening {
  ProofLeaf leaf;
  std::vector<Sha256Digest> path;
};
std::vector<ProofOpening> OpenProof(const ProofTree &tree, const std::vector<uint64_t> &indices);
bool VerifyOpening(const Sha256Digest &root, uint64_t jobs, const ProofOpening &o);

struct ProofVerdict {
  bool ok = false;
  std::string reason; // first failure (empty when ok)
  uint64_t recomputed = 0;   // distinct finished jobs recomputed
  uint64_t holesSampled = 0; // samples that hit a declared hole
};
// recompute(seq) returns the checksum job `seq` of the committed run must have.
ProofVerdict VerifyWorkProof(const ProofCommitment &c, const Sha256Digest &randomness,
                             const std::vector<ProofOpening> &openings, int samples,
                             const std::function<uint64_t(uint64_t seq)> &recompute);
