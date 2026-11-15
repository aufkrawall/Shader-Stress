// WorkProof.cpp - Merkle commitment, sampling and verification of benchmark
// job results (see WorkProof.h). Every hash input starts with a distinct
// domain byte + tag, so a leaf, node, commitment or sample hash can never be
// reinterpreted as another kind.
#include "engine/WorkProof.h"
#include <algorithm>
#include <map>

namespace {
enum : uint8_t { kDomLeaf = 0, kDomNode = 1, kDomPad = 2, kDomCommit = 3, kDomSample = 4,
                 kDomSeed = 5, kDomLocal = 6 };

Sha256 Tagged(uint8_t domain, const char tag[4]) {
  Sha256 h;
  h.UpdateByte(domain);
  h.Update(tag, 4);
  return h;
}

const Sha256Digest &PadHash() {
  static const Sha256Digest pad = [] { return Tagged(kDomPad, "SSPP").Final(); }();
  return pad;
}

uint64_t PaddedSize(uint64_t jobs) {
  uint64_t n = 1;
  while (n < jobs) n <<= 1;
  return n;
}

int PathLength(uint64_t jobs) {
  int depth = 0;
  for (uint64_t n = PaddedSize(jobs); n > 1; n >>= 1) ++depth;
  return depth;
}
} // namespace

uint64_t RunSeedFromChallenge(const std::string &challenge) {
  Sha256 h = Tagged(kDomSeed, "SSRS");
  h.Update(challenge.data(), challenge.size());
  const uint64_t seed = h.Final().Low64();
  return seed ? seed : 0x9E3779B97F4A7C15ull; // 0 is never a valid run seed
}

Sha256Digest ProofLeafHash(const ProofLeaf &leaf) {
  Sha256 h = Tagged(kDomLeaf, "SSPL");
  h.UpdateU64(leaf.seq);
  h.UpdateByte(leaf.done ? 1 : 0);
  h.UpdateU64(leaf.done ? leaf.result : 0);
  return h.Final();
}

Sha256Digest ProofNodeHash(const Sha256Digest &left, const Sha256Digest &right) {
  Sha256 h = Tagged(kDomNode, "SSPN");
  h.Update(left.b, sizeof(left.b));
  h.Update(right.b, sizeof(right.b));
  return h.Final();
}

void ProofTree::Build(const std::vector<uint64_t> &results, const std::vector<uint8_t> &done) {
  jobs_ = std::min<uint64_t>(results.size(), done.size());
  results_.assign(results.begin(), results.begin() + (ptrdiff_t)jobs_);
  done_.assign(done.begin(), done.begin() + (ptrdiff_t)jobs_);
  levels_.clear();
  std::vector<Sha256Digest> level(PaddedSize(jobs_), PadHash());
  for (uint64_t i = 0; i < jobs_; ++i) level[i] = ProofLeafHash(Leaf(i));
  levels_.push_back(std::move(level));
  while (levels_.back().size() > 1) {
    const std::vector<Sha256Digest> &below = levels_.back();
    std::vector<Sha256Digest> up(below.size() / 2);
    for (size_t i = 0; i < up.size(); ++i) up[i] = ProofNodeHash(below[2 * i], below[2 * i + 1]);
    levels_.push_back(std::move(up));
  }
}

ProofLeaf ProofTree::Leaf(uint64_t index) const {
  ProofLeaf leaf;
  leaf.seq = index;
  if (index < jobs_ && done_[index]) {
    leaf.done = true;
    leaf.result = results_[index];
  }
  return leaf;
}

std::vector<Sha256Digest> ProofTree::Path(uint64_t index) const {
  std::vector<Sha256Digest> path;
  for (size_t lvl = 0; lvl + 1 < levels_.size(); ++lvl, index >>= 1)
    path.push_back(levels_[lvl][index ^ 1]);
  return path;
}

Sha256Digest CommitmentDigest(const ProofCommitment &c) {
  Sha256 h = Tagged(kDomCommit, "SSPC");
  h.UpdateU64(kProofFormat);
  h.UpdateU64(c.runSeed);
  h.UpdateU64(c.workload);
  h.UpdateU64(c.workloadRev);
  h.UpdateU64(c.threads);
  h.UpdateU64(c.jobs);
  h.UpdateU64(c.holes.size());
  for (uint64_t hole : c.holes) h.UpdateU64(hole);
  h.Update(c.treeRoot.b, sizeof(c.treeRoot.b));
  return h.Final();
}

std::string CheckProofShape(const ProofCommitment &c) {
  if (c.runSeed == 0) return "run seed is 0";
  if (c.workloadRev == 0) return "no benchmark workload revision";
  if (c.jobs == 0) return "no jobs";
  if (c.threads == 0 || c.threads > kProofMaxThreads)
    return "thread count " + std::to_string(c.threads) + " out of range";
  if (c.holes.size() > c.threads)
    return std::to_string(c.holes.size()) + " unfinished jobs exceed " +
           std::to_string(c.threads) + " threads";
  const uint64_t window = std::min<uint64_t>(c.jobs, kProofHoleWindowPerThread * c.threads);
  for (size_t i = 0; i < c.holes.size(); ++i) {
    const uint64_t hole = c.holes[i];
    if (i > 0 && hole <= c.holes[i - 1]) return "unfinished jobs not strictly ascending";
    if (hole >= c.jobs) return "unfinished job " + std::to_string(hole) + " beyond job count";
    if (hole < c.jobs - window)
      return "unfinished job " + std::to_string(hole) + " older than the last " +
             std::to_string(window) + " jobs";
  }
  return {};
}

std::vector<uint64_t> ProofSampleIndices(const Sha256Digest &randomness, uint64_t jobs,
                                         int count) {
  std::vector<uint64_t> out;
  if (jobs == 0 || count <= 0) return out;
  out.reserve((size_t)count);
  for (int j = 0; j < count; ++j) {
    Sha256 h = Tagged(kDomSample, "SSPS");
    h.Update(randomness.b, sizeof(randomness.b));
    h.UpdateU64((uint64_t)j);
    // Modulo bias is below 2^-40 for any realistic job count.
    out.push_back(h.Final().Low64() % jobs);
  }
  return out;
}

Sha256Digest LocalProofRandomness(const Sha256Digest &commitmentDigest) {
  Sha256 h = Tagged(kDomLocal, "SSLR");
  h.Update(commitmentDigest.b, sizeof(commitmentDigest.b));
  return h.Final();
}

std::vector<ProofOpening> OpenProof(const ProofTree &tree, const std::vector<uint64_t> &indices) {
  std::vector<ProofOpening> out;
  out.reserve(indices.size());
  for (uint64_t idx : indices) out.push_back({tree.Leaf(idx), tree.Path(idx)});
  return out;
}

bool VerifyOpening(const Sha256Digest &root, uint64_t jobs, const ProofOpening &o) {
  if (o.leaf.seq >= jobs || (int)o.path.size() != PathLength(jobs)) return false;
  if (!o.leaf.done && o.leaf.result != 0) return false; // one canonical hole leaf
  Sha256Digest cur = ProofLeafHash(o.leaf);
  uint64_t index = o.leaf.seq;
  for (const Sha256Digest &sibling : o.path) {
    cur = (index & 1) ? ProofNodeHash(sibling, cur) : ProofNodeHash(cur, sibling);
    index >>= 1;
  }
  return cur == root;
}

ProofVerdict VerifyWorkProof(const ProofCommitment &c, const Sha256Digest &randomness,
                             const std::vector<ProofOpening> &openings, int samples,
                             const std::function<uint64_t(uint64_t seq)> &recompute) {
  ProofVerdict v;
  v.reason = CheckProofShape(c);
  if (!v.reason.empty()) return v;
  const std::vector<uint64_t> indices = ProofSampleIndices(randomness, c.jobs, samples);
  if (openings.size() != indices.size()) {
    v.reason = "expected " + std::to_string(indices.size()) + " openings, got " +
               std::to_string(openings.size());
    return v;
  }
  std::map<uint64_t, uint64_t> expected; // seq -> recomputed checksum (samples repeat)
  for (size_t j = 0; j < indices.size(); ++j) {
    const ProofOpening &o = openings[j];
    const std::string at = "sample " + std::to_string(j) + " (job " + std::to_string(indices[j]) + ")";
    if (o.leaf.seq != indices[j]) {
      v.reason = at + ": opened job " + std::to_string(o.leaf.seq) + " instead";
      return v;
    }
    if (!VerifyOpening(c.treeRoot, c.jobs, o)) {
      v.reason = at + ": Merkle path does not match the committed root";
      return v;
    }
    const bool declaredHole = std::binary_search(c.holes.begin(), c.holes.end(), o.leaf.seq);
    if (declaredHole != !o.leaf.done) {
      v.reason = at + (declaredHole ? ": declared unfinished but committed as finished"
                                     : ": committed as unfinished but not declared");
      return v;
    }
    if (!o.leaf.done) {
      ++v.holesSampled;
      continue;
    }
    auto it = expected.find(o.leaf.seq);
    if (it == expected.end()) {
      it = expected.emplace(o.leaf.seq, recompute(o.leaf.seq)).first;
      ++v.recomputed;
    }
    if (it->second != o.leaf.result) {
      v.reason = at + ": result does not match the recomputed job";
      return v;
    }
  }
  v.ok = true;
  return v;
}
