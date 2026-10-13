// SelfTestProof.cpp - --self-test units for SHA-256, the benchmark work
// proof (Merkle commitment, sampling, openings, verification) and the JSON
// reader/writer of result files. Pure computation on synthetic job results:
// no workload runs here.
#include "core/Common.h"
#include "core/Json.h"
#include "engine/WorkProof.h"
#include <algorithm>
#include <cstring>
#include <string>

using SelfCheckFn = void (*)(bool ok, const char *name, const std::string &detail);

namespace {
struct Checker {
  SelfCheckFn fn;
  void operator()(bool ok, const char *name, const std::string &detail = {}) const {
    fn(ok, name, detail);
  }
};

std::string HexOf(const std::string &s) { return DigestHex(Sha256Of(s.data(), s.size())); }

void TestSha256(Checker check) {
  // FIPS 180-4 / NIST example vectors.
  check(HexOf("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha256: empty message", HexOf(""));
  check(HexOf("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "sha256: \"abc\"", HexOf("abc"));
  const std::string two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  check(HexOf(two) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "sha256: 448-bit two-block message", HexOf(two));
  Sha256 million;
  const std::string chunk(1000, 'a');
  for (int i = 0; i < 1000; ++i) million.Update(chunk.data(), chunk.size());
  const std::string mHex = DigestHex(million.Final());
  check(mHex == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        "sha256: one million 'a' in 1000-byte updates", mHex);
  Sha256 split; // odd-sized updates straddle block boundaries
  const std::string text(200, 'x');
  for (size_t off = 0; off < text.size(); off += 7)
    split.Update(text.data() + off, std::min<size_t>(7, text.size() - off));
  check(split.Final() == Sha256Of(text.data(), text.size()),
        "sha256: split updates equal one-shot hash");
  Sha256Digest back;
  const Sha256Digest d = Sha256Of("abc", 3);
  std::string upper = DigestHex(d);
  upper[0] = 'B';
  check(DigestFromHex(DigestHex(d), back) && back == d && !DigestFromHex(upper, back) &&
            !DigestFromHex(DigestHex(d).substr(1), back),
        "sha256: hex roundtrip, upper case / short input rejected");
}

// Synthetic "job": what an honest worker computes for `seq` of run `seed`.
uint64_t FakeJob(uint64_t seed, uint64_t seq) { return Mix64(seed ^ (seq * GOLDEN_RATIO)) | 1; }

struct Run {
  ProofCommitment c;
  ProofTree tree;
};

// `jobs` jobs, the listed ones unfinished; `bad` jobs carry a wrong result.
Run MakeRun(uint64_t jobs, uint32_t threads, const std::vector<uint64_t> &holes,
            const std::vector<uint64_t> &bad = {}) {
  Run r;
  r.c.runSeed = 0x1234567890ABCDEFull;
  r.c.workload = 3;
  r.c.threads = threads;
  r.c.jobs = jobs;
  r.c.holes = holes;
  std::vector<uint64_t> results(jobs);
  std::vector<uint8_t> done(jobs, 1);
  for (uint64_t i = 0; i < jobs; ++i) results[i] = FakeJob(r.c.runSeed, i);
  for (uint64_t h : holes) done[h] = 0, results[h] = 0;
  for (uint64_t b : bad) results[b] ^= 0x10;
  r.tree.Build(results, done);
  r.c.treeRoot = r.tree.Root();
  return r;
}

ProofVerdict Verify(const Run &r, const Sha256Digest &rnd, std::vector<ProofOpening> openings) {
  const uint64_t seed = r.c.runSeed;
  return VerifyWorkProof(r.c, rnd, openings, kProofSamples,
                         [seed](uint64_t seq) { return FakeJob(seed, seq); });
}

ProofVerdict VerifyHonestOpenings(const Run &r, const Sha256Digest &rnd) {
  return Verify(r, rnd, OpenProof(r.tree, ProofSampleIndices(rnd, r.c.jobs, kProofSamples)));
}

void TestProofTree(Checker check) {
  Run r = MakeRun(13, 2, {11, 12});
  bool allOpen = true;
  for (uint64_t i = 0; i < 13; ++i)
    allOpen = allOpen && VerifyOpening(r.c.treeRoot, 13, OpenProof(r.tree, {i})[0]);
  check(allOpen, "proof: every leaf of a 13-job tree (2 holes) opens against the root");
  ProofOpening o = OpenProof(r.tree, {5})[0];
  ProofOpening tampered = o;
  tampered.leaf.result ^= 1;
  ProofOpening moved = o;
  moved.leaf.seq = 4;
  ProofOpening shortPath = o;
  shortPath.path.pop_back();
  ProofOpening holeAsDone = OpenProof(r.tree, {11})[0];
  holeAsDone.leaf.done = true;
  ProofOpening beyond = o;
  beyond.leaf.seq = 13;
  check(!VerifyOpening(r.c.treeRoot, 13, tampered) && !VerifyOpening(r.c.treeRoot, 13, moved) &&
            !VerifyOpening(r.c.treeRoot, 13, shortPath) &&
            !VerifyOpening(r.c.treeRoot, 13, holeAsDone) &&
            !VerifyOpening(r.c.treeRoot, 13, beyond) && !VerifyOpening(r.c.treeRoot, 17, o),
        "proof: changed result / position / path / hole flag / tree depth fail to open");
  // The root does not bind the job count within one padded size: a claimed
  // count above the real one is caught because the extra positions hold
  // padding, which opens as no leaf at all.
  ProofOpening pad = OpenProof(r.tree, {13})[0];
  pad.leaf.done = true;
  pad.leaf.result = FakeJob(r.c.runSeed, 13);
  check(!VerifyOpening(r.c.treeRoot, 16, pad),
        "proof: positions beyond the real job count (padding) never open");
  Run other = MakeRun(13, 2, {11, 12}, {3});
  Run moreHoles = MakeRun(13, 2, {12});
  check(other.c.treeRoot != r.c.treeRoot && moreHoles.c.treeRoot != r.c.treeRoot,
        "proof: root depends on every result and every finished flag");
  Run one = MakeRun(1, 1, {});
  check(one.tree.Path(0).empty() && VerifyOpening(one.c.treeRoot, 1, OpenProof(one.tree, {0})[0]),
        "proof: single-job tree is its leaf");
  ProofCommitment c2 = r.c;
  c2.holes = {11};
  check(CommitmentDigest(c2) != CommitmentDigest(r.c) && CommitmentDigest(r.c) == CommitmentDigest(r.c),
        "proof: commitment digest binds the declared holes");
  check(RunSeedFromChallenge("a") == RunSeedFromChallenge("a") &&
            RunSeedFromChallenge("a") != RunSeedFromChallenge("b") && RunSeedFromChallenge("") != 0,
        "proof: run seed from challenge is deterministic, distinct and non-zero");
}

void TestProofShape(Checker check) {
  ProofCommitment c;
  c.runSeed = 7;
  c.threads = 2;
  c.jobs = 1000;
  c.holes = {998, 999};
  auto shape = [&](const char *name, bool wantOk) {
    const std::string why = CheckProofShape(c);
    check(why.empty() == wantOk, name, why.empty() ? "accepted" : why);
  };
  shape("proof shape: 2 recent holes with 2 threads accepted", true);
  c.holes = {997, 998, 999};
  shape("proof shape: more holes than threads rejected", false);
  c.holes = {999, 998};
  shape("proof shape: unsorted holes rejected", false);
  c.holes = {1000};
  shape("proof shape: hole beyond the job count rejected", false);
  c.holes = {1000 - 2 * kProofHoleWindowPerThread};
  shape("proof shape: hole at the window edge accepted", true);
  c.holes = {1000 - 2 * kProofHoleWindowPerThread - 1};
  shape("proof shape: hole older than the window rejected (no dropping costly jobs)", false);
  c.holes.clear();
  c.threads = 0;
  shape("proof shape: zero threads rejected", false);
  c.threads = 2;
  c.jobs = 0;
  shape("proof shape: zero jobs rejected", false);
  c.jobs = 3;
  c.holes = {0, 1};
  shape("proof shape: tiny run may hold its holes anywhere", true);
}

void TestProofVerify(Checker check) {
  const uint64_t jobs = 5000;
  Run honest = MakeRun(jobs, 4, {4997, 4999});
  const Sha256Digest rnd = Sha256Of("server randomness", 17);
  ProofVerdict v = VerifyHonestOpenings(honest, rnd);
  check(v.ok && v.recomputed > 200, "proof verify: honest run passes 256 samples",
        v.reason + " recomputed " + std::to_string(v.recomputed));

  // A run with 10% fabricated results: caught for every one of 20 server draws.
  std::vector<uint64_t> bad;
  for (uint64_t i = 0; i < jobs; i += 10) bad.push_back(i);
  Run cheat = MakeRun(jobs, 4, {}, bad);
  int caught = 0;
  for (int draw = 0; draw < 20; ++draw) {
    const std::string s = "draw " + std::to_string(draw);
    caught += VerifyHonestOpenings(cheat, Sha256Of(s.data(), s.size())).ok ? 0 : 1;
  }
  check(caught == 20, "proof verify: 10% fabricated results caught in 20/20 draws",
        std::to_string(caught) + "/20");

  // Only one bad job, and it is sampled: must fail with a precise reason.
  const uint64_t hit = ProofSampleIndices(rnd, jobs, kProofSamples)[0];
  Run single = MakeRun(jobs, 4, {}, {hit});
  v = VerifyHonestOpenings(single, rnd);
  check(!v.ok && v.reason.find("recomputed") != std::string::npos,
        "proof verify: a sampled wrong result names the job", v.reason);

  // Openings for other randomness (client picks its own samples) fail.
  v = Verify(honest, rnd, OpenProof(honest.tree, ProofSampleIndices(Sha256Of("x", 1), jobs, kProofSamples)));
  check(!v.ok && v.reason.find("instead") != std::string::npos,
        "proof verify: openings not drawn from the verifier randomness fail", v.reason);

  // Claimed fewer holes than the tree has: undeclared holes are caught when
  // sampled. Declare none for a tree whose first sample is a hole.
  Run undeclared = MakeRun(jobs, 4, {});
  {
    std::vector<uint64_t> results(jobs);
    std::vector<uint8_t> done(jobs, 1);
    for (uint64_t i = 0; i < jobs; ++i) results[i] = FakeJob(undeclared.c.runSeed, i);
    done[hit] = 0;
    results[hit] = 0;
    undeclared.tree.Build(results, done);
    undeclared.c.treeRoot = undeclared.tree.Root();
  }
  v = VerifyHonestOpenings(undeclared, rnd);
  check(!v.ok && v.reason.find("not declared") != std::string::npos,
        "proof verify: undeclared unfinished job fails", v.reason);

  Run lying = honest;
  lying.c.holes = {4999}; // tree still has 4997 unfinished: count would be inflated
  bool lyingCaught = false;
  for (int draw = 0; draw < 1000 && !lyingCaught; ++draw) {
    const std::string s = "hole draw " + std::to_string(draw);
    const Sha256Digest r = Sha256Of(s.data(), s.size());
    const auto idx = ProofSampleIndices(r, jobs, kProofSamples);
    if (std::find(idx.begin(), idx.end(), 4997ull) == idx.end()) continue;
    lyingCaught = !VerifyHonestOpenings(lying, r).ok;
  }
  check(lyingCaught, "proof verify: hiding a hole fails once the hole is sampled");

  std::vector<ProofOpening> missing =
      OpenProof(honest.tree, ProofSampleIndices(rnd, jobs, kProofSamples));
  missing.pop_back();
  v = Verify(honest, rnd, missing);
  check(!v.ok, "proof verify: missing openings fail", v.reason);

  Run tooManyHoles = MakeRun(jobs, 1, {4997, 4999});
  v = VerifyHonestOpenings(tooManyHoles, rnd);
  check(!v.ok && v.reason.find("exceed") != std::string::npos,
        "proof verify: shape violations fail before any recompute", v.reason);

  const Sha256Digest local = LocalProofRandomness(CommitmentDigest(honest.c));
  check(local != rnd && VerifyHonestOpenings(honest, local).ok,
        "proof verify: local (offline) randomness round trip");
}
void TestJson(Checker check) {
  JsonValue v;
  std::string err;
  const std::string doc =
      "{\"a\": [1, 18446744073709551615, -2.5e3, true, false, null],"
      " \"s\": \"x\\\"\\\\\\n\\u00e9\\ud83d\\ude00\", \"h\": \"00ff\", \"o\": {}}";
  const bool ok = ParseJson(doc, v, &err);
  uint64_t big = 0, one = 0, hex = 0, neg = 0;
  const JsonValue *a = v.Find("a"), *s = v.Find("s"), *h = v.Find("h");
  check(ok && a && a->items.size() == 6 && a->items[0].GetU64(one) && one == 1 &&
            a->items[1].GetU64(big) && big == UINT64_MAX && !a->items[2].GetU64(neg) &&
            a->items[3].boolean && !a->items[4].boolean && a->items[5].IsNull() && s &&
            s->text == "x\"\\\n\xC3\xA9\xF0\x9F\x98\x80" && h && h->GetHexU64(hex) &&
            hex == 0xFF && v.Find("o") && v.Find("missing") == nullptr,
        "json: values, exact u64, escapes, surrogate pair, hex accessor", err);
  const char *bad[] = {"",          "{",           "{\"a\":1,}",       "[1 2]",
                       "01",        "1.",          "\"\\x\"",          "\"a\nb\"",
                       "{\"a\":1} x", "{\"a\":1,\"a\":2}", "\"\\ud83d\"", "tru",
                       "-"};
  int rejected = 0;
  for (const char *b : bad) rejected += ParseJson(b, v) ? 0 : 1;
  check(rejected == (int)(sizeof(bad) / sizeof(bad[0])),
        "json: malformed documents, duplicate keys, lone surrogates rejected",
        std::to_string(rejected) + " of " + std::to_string(sizeof(bad) / sizeof(bad[0])));
  std::string deep(40, '[');
  deep += std::string(40, ']');
  check(!ParseJson(deep, v, &err) && err.find("deep") != std::string::npos,
        "json: nesting depth limited", err);
  JsonValue n;
  uint64_t over = 0;
  check(ParseJson("18446744073709551616", n) && !n.GetU64(over) &&
            ParseJson("\"0123456789abcdef0\"", n) && !n.GetHexU64(over) &&
            ParseJson("\"ABCD\"", n) && !n.GetHexU64(over),
        "json: u64 overflow, long or upper-case hex rejected");
  JsonValue back;
  const std::string tricky = "q\"b\\s\x01\n\xC3\xA9";
  check(ParseJson(JsonQuote(tricky), back) && back.text == tricky &&
            JsonHex64(0x1234) == "\"0000000000001234\"",
        "json: writer quotes round-trip, fixed-width hex");
}
} // namespace

void RunProofSelfTests(SelfCheckFn fn) {
  const Checker check{fn};
  TestSha256(check);
  TestProofTree(check);
  TestProofShape(check);
  TestProofVerify(check);
  TestJson(check);
}
