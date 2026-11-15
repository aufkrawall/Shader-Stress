// CliResult.cpp - `--verify-result <file>`: checks a benchmark result file's
// work proof by recomputing the sampled jobs with this binary (the leaderboard
// verifier runs exactly this command). Recomputes at most kProofSamples jobs
// on --threads threads (default 1): seconds of work, not a stress run.
#include "app/Cli.h"
#include "core/Json.h"
#include "engine/BenchProof.h"
#include "engine/Verification.h"
#include "workloads/Workloads.h"
#include <algorithm>
#include <atomic>
#include <fstream>
#include <map>
#include <sstream>
#include <thread>

namespace {
struct LoadedResult {
  ProofCommitment c;
  Sha256Digest commitment;
  std::string randomnessSource;
  Sha256Digest randomness;
  std::vector<ProofOpening> openings;
  std::string simModel;
  std::string challenge; // empty: none
  bool complete = false;
  uint64_t benchJobs = 0;
  uint64_t errors = 0;
};

bool Fail(std::string &err, const std::string &why) {
  err = why;
  return false;
}

bool GetDigest(const JsonValue *v, Sha256Digest &out) {
  return v && v->type == JsonValue::Type::String && DigestFromHex(v->text, out);
}

bool LoadResult(const std::string &text, LoadedResult &r, std::string &err) {
  JsonValue doc;
  std::string perr;
  if (!ParseJson(text, doc, &perr)) return Fail(err, "not valid JSON: " + perr);
  const JsonValue *fmt = doc.Find("format"), *ver = doc.Find("formatVersion");
  uint64_t version = 0;
  if (!fmt || fmt->text != "shaderstress-result" || !ver || !ver->GetU64(version))
    return Fail(err, "not a ShaderStress result file");
  if (version != kProofFormat)
    return Fail(err, "result format " + std::to_string(version) + " is not supported by this build");
  const JsonValue *app = doc.Find("app"), *bench = doc.Find("benchmark"),
                  *proof = doc.Find("proof");
  if (!app || !bench || !proof) return Fail(err, "missing app/benchmark/proof section");
  if (const JsonValue *m = app->Find("simModel")) r.simModel = m->text;
  const JsonValue *complete = bench->Find("complete");
  r.complete = complete && complete->type == JsonValue::Type::Bool && complete->boolean;
  const JsonValue *bj = bench->Find("jobs"), *be = bench->Find("errors");
  if (!bj || !bj->GetU64(r.benchJobs) || !be || !be->GetU64(r.errors))
    return Fail(err, "benchmark jobs/errors missing");

  uint64_t workload = 0, threads = 0, rev = 0;
  const JsonValue *ch = proof->Find("challenge"), *seed = proof->Find("runSeed"),
                  *wl = proof->Find("workload"), *wr = proof->Find("workloadRev"),
                  *th = proof->Find("threads"),
                  *jobs = proof->Find("jobs"), *holes = proof->Find("holes");
  if (!ch || !(ch->IsNull() || ch->type == JsonValue::Type::String))
    return Fail(err, "proof.challenge missing");
  r.challenge = ch->IsNull() ? std::string() : ch->text;
  if (!seed || !seed->GetHexU64(r.c.runSeed)) return Fail(err, "proof.runSeed missing");
  if (!wl || !wl->GetU64(workload) || workload > WL_SCALAR_SIM)
    return Fail(err, "proof.workload invalid");
  if (!wr || !wr->GetU64(rev) || rev == 0 || rev > 0xFFFFFFFFull)
    return Fail(err, "proof.workloadRev invalid");
  if (!th || !th->GetU64(threads) || threads > kProofMaxThreads)
    return Fail(err, "proof.threads invalid");
  if (!jobs || !jobs->GetU64(r.c.jobs)) return Fail(err, "proof.jobs missing");
  if (!holes || holes->type != JsonValue::Type::Array) return Fail(err, "proof.holes missing");
  r.c.workload = (uint32_t)workload;
  r.c.workloadRev = (uint32_t)rev;
  r.c.threads = (uint32_t)threads;
  for (const JsonValue &h : holes->items) {
    uint64_t v = 0;
    if (!h.GetU64(v)) return Fail(err, "proof.holes entry invalid");
    r.c.holes.push_back(v);
  }
  if (!GetDigest(proof->Find("root"), r.c.treeRoot)) return Fail(err, "proof.root invalid");
  if (!GetDigest(proof->Find("commitment"), r.commitment))
    return Fail(err, "proof.commitment invalid");
  const JsonValue *rnd = proof->Find("randomness");
  const JsonValue *src = rnd ? rnd->Find("source") : nullptr;
  if (!src || src->type != JsonValue::Type::String || !GetDigest(rnd->Find("value"), r.randomness))
    return Fail(err, "proof.randomness invalid");
  r.randomnessSource = src->text;

  const JsonValue *ops = proof->Find("openings");
  if (!ops || ops->type != JsonValue::Type::Array) return Fail(err, "proof.openings missing");
  for (const JsonValue &o : ops->items) {
    ProofOpening op;
    const JsonValue *s = o.Find("seq"), *d = o.Find("done"), *res = o.Find("result"),
                    *path = o.Find("path");
    if (!s || !s->GetU64(op.leaf.seq) || !d || d->type != JsonValue::Type::Bool || !res ||
        !res->GetHexU64(op.leaf.result) || !path || path->type != JsonValue::Type::Array)
      return Fail(err, "proof opening " + std::to_string(r.openings.size()) + " malformed");
    op.leaf.done = d->boolean;
    for (const JsonValue &p : path->items) {
      Sha256Digest h;
      if (!GetDigest(&p, h)) return Fail(err, "proof opening path entry malformed");
      op.path.push_back(h);
    }
    r.openings.push_back(std::move(op));
  }
  return true;
}

uint64_t RecomputeJob(const ProofCommitment &c, uint64_t seq) {
  const uint64_t pair = seq >> 1;
  const uint64_t seed = SeedForPair(pair, c.runSeed);
  const int complexity = ComplexityForPair(pair, c.runSeed, MODE_BENCHMARK);
  BeginJob((int)c.workload, seed, complexity);
  return RunComputeWorkload((WorkloadType)c.workload, seed, complexity);
}

// Recomputes every distinct finished job among the openings on `threads` threads.
std::map<uint64_t, uint64_t> RecomputeSamples(const LoadedResult &r, int threads) {
  std::vector<uint64_t> seqs;
  for (const ProofOpening &o : r.openings)
    if (o.leaf.done && o.leaf.seq < r.c.jobs) seqs.push_back(o.leaf.seq);
  std::sort(seqs.begin(), seqs.end());
  seqs.erase(std::unique(seqs.begin(), seqs.end()), seqs.end());
  std::vector<uint64_t> out(seqs.size());
  std::atomic<size_t> next{0};
  auto work = [&] {
    SetFpuFlushMode(); // per thread, as on the workers
    for (size_t i; (i = next.fetch_add(1)) < seqs.size();) out[i] = RecomputeJob(r.c, seqs[i]);
  };
  std::vector<std::thread> pool;
  for (int t = 1; t < threads; ++t) pool.emplace_back(work);
  work();
  for (auto &t : pool) t.join();
  std::map<uint64_t, uint64_t> m;
  for (size_t i = 0; i < seqs.size(); ++i) m[seqs[i]] = out[i];
  return m;
}
} // namespace

int RunVerifyResultCommand(const CliOptions &options) {
  const std::string path = ToNarrow(options.verifyResultPath);
  std::ifstream f(path, std::ios::binary);
  std::ostringstream buf;
  buf << f.rdbuf();
  if (!f) {
    std::cout << "=== RESULT INVALID ===\nCannot read " << path << '\n';
    return (int)CliExitCode::VerificationFailed;
  }
  LoadedResult r;
  std::string err;
  auto invalid = [&](const std::string &why) {
    std::cout << "=== RESULT INVALID ===\nFile: " << path << "\nReason: " << why << '\n';
    return (int)CliExitCode::VerificationFailed;
  };
  if (!LoadResult(buf.str(), r, err)) return invalid(err);
  if (CommitmentDigest(r.c) != r.commitment)
    return invalid("commitment does not match the proof fields");
  if (r.benchJobs != r.c.Completed())
    return invalid("benchmark.jobs " + std::to_string(r.benchJobs) + " differs from the proof's " +
                   std::to_string(r.c.Completed()));
  if (r.randomnessSource != "local")
    return invalid("randomness source '" + r.randomnessSource + "' cannot be checked offline");
  if (r.randomness != LocalProofRandomness(r.commitment))
    return invalid("local randomness is not derived from the commitment");
  if (r.c.workloadRev != kBenchWorkloadRev)
    return invalid("result was produced by benchmark workload revision " +
                   std::to_string(r.c.workloadRev) + ", this build computes revision " +
                   std::to_string(kBenchWorkloadRev));
  if (r.simModel != BenchSimModel())
    return invalid("result was produced by sim model '" + r.simModel + "', this build runs '" +
                   BenchSimModel() + "'");

  InitializeRuntime(true);
  g_Cpu = GetCpuInfo();
  SetFpuFlushMode();
  DetectBestConfig();
  if ((r.c.workload == WL_AVX2 && !(g_Cpu.hasAVX2 && g_Cpu.hasFMA)) ||
      (r.c.workload == WL_AVX512 && !g_Cpu.hasAVX512F) || r.c.workload == WL_AUTO)
    return invalid("this CPU cannot recompute workload " + std::to_string(r.c.workload));
  const int threads = std::max(1, options.run.threadLimit);
  g_App.Log(L"Verify result: " + ToWide(path) + L", " + std::to_wstring(r.c.jobs) + L" jobs, " +
            std::to_wstring(r.openings.size()) + L" openings, " + std::to_wstring(threads) +
            L" thread(s)");
  const std::map<uint64_t, uint64_t> expected = RecomputeSamples(r, threads);
  const ProofVerdict v =
      VerifyWorkProof(r.c, r.randomness, r.openings, kProofSamples, [&](uint64_t seq) {
        auto it = expected.find(seq); // precomputed in parallel; never missing in practice
        return it != expected.end() ? it->second : RecomputeJob(r.c, seq);
      });
  g_App.Log(L"Verify result: " + (v.ok ? std::wstring(L"proof OK") : L"FAILED: " + ToWide(v.reason)) +
            L" (" + std::to_wstring(v.recomputed) + L" jobs recomputed)");
  CleanupWorkers();
  if (!v.ok) return invalid(v.reason);

  std::vector<std::string> notEligible;
  if (r.challenge.empty()) notEligible.push_back("no server challenge");
  if (!r.complete) notEligible.push_back("shortened window");
  if (r.c.workload != WL_SCALAR_SIM) notEligible.push_back("workload is not scalar-sim");
  if (r.simModel != "v5") notEligible.push_back("sim model is not v5");
  if (r.errors) notEligible.push_back("hardware errors");
  std::cout << "=== PROOF OK ===\nFile: " << path << "\nJobs: " << r.c.Completed() << " ("
            << r.c.holes.size() << " unfinished at the cut)\nSamples: " << r.openings.size()
            << " (" << v.recomputed << " distinct jobs recomputed, " << v.holesSampled
            << " unfinished)\nRandomness: local (offline check only)\n";
  std::cout << "Leaderboard: not eligible (local randomness";
  for (const std::string &why : notEligible) std::cout << "; " << why;
  std::cout << ")\n";
  return (int)CliExitCode::Success;
}
