// WorkloadRealisticV5Spill.cpp - Realistic V5 spill code (ACO spill.cpp and
// its spill lowering in spirit, on the linear-scan allocator's choices): a
// spilled temporary is stored right after its definition (phi definitions
// after the block's phis) and reloaded into a new short-lived temporary in
// front of every use (phi operands at the end of the logical predecessor, so
// the parallel copies read the reload). VGPRs go to per-lane scratch memory
// (buffer_store_dword / buffer_load_dword through a scratch descriptor loaded
// after the shader inputs), SGPRs to lanes of linear VGPRs (v_writelane_b32 /
// v_readlane_b32; exec-independent, live for the whole program). Spilled
// temporaries share slots when their live ranges, kept in original
// instruction positions (MInst::pad), do not overlap. The scratch size goes
// into the program header. ValidateSpills (diagnostic runs) follows the slot
// contents over the linear CFG and checks every reload.
#include "workloads/WorkloadRealisticV5Mach.h"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace simv5 {
namespace {
constexpr uint32_t kScratchRingOffset = 0; // RING_SCRATCH descriptor in the table at s[0:1]

uint32_t NewTemp(Mach &m, uint8_t cls, uint8_t size, uint8_t state) {
  MTemp t{};
  t.def = kNone;
  t.hint = t.fixed = t.reloadOf = kNone;
  t.phys = kPhysSpill;
  t.cls = cls;
  t.size = size;
  t.spill = state;
  m.temps.push_back(t);
  return (uint32_t)m.temps.size() - 1;
}

MInst Blank(uint32_t op, uint32_t block, uint32_t anchor) {
  MInst mi;
  std::memset(&mi, 0xFF, sizeof(mi)); // operands / definitions kONone, node / aux kNone
  mi.op = (uint16_t)op;
  mi.nops = mi.ndefs = 0;
  mi.mods = mi.flags = 0;
  mi.imm = 0;
  mi.literal = 0;
  mi.block = block;
  mi.pad = anchor;
  return mi;
}

enum SpillOp { kNotSpill, kStoreV, kLoadV, kStoreS, kLoadS };
inline SpillOp SpillOpOf(const MInst &mi) {
  if (mi.aux == kNone) return kNotSpill;
  switch (mi.op) {
  case m_buffer_store_dword: return kStoreV;
  case m_buffer_load_dword: return kLoadV;
  case m_v_writelane_b32: return kStoreS;
  case m_v_readlane_b32: return kLoadS;
  default: return kNotSpill;
  }
}

// Slots per register class: interval scan in original positions; a slot is
// free again once its last range ended strictly before the next one starts.
uint32_t AssignSlots(Mach &m, uint8_t cls) {
  std::vector<uint32_t> &order = m.spillOrder, &end = m.slotEnd;
  order.clear();
  for (uint32_t t = 0; t < m.temps.size(); ++t) {
    const MTemp &x = m.temps[t];
    if ((x.spill == kSpillPending || x.spill == kSpillDone) && x.cls == cls) order.push_back(t);
  }
  std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
    const MTemp &x = m.temps[a], &y = m.temps[b];
    return x.obeg != y.obeg ? x.obeg < y.obeg : a < b;
  });
  end.clear();
  uint32_t used = 0;
  for (uint32_t t : order) {
    MTemp &x = m.temps[t];
    uint32_t s = 0;
    for (;; ++s) {
      bool free = true;
      for (uint32_t k = 0; k < x.size && free; ++k)
        free = s + k >= end.size() || end[s + k] == kNone || end[s + k] < x.obeg;
      if (free) break;
    }
    if (end.size() < s + x.size) end.resize(s + x.size, kNone);
    for (uint32_t k = 0; k < x.size; ++k) end[s + k] = x.oend;
    x.slot = s;
    used = std::max(used, s + x.size);
  }
  return used;
}
} // namespace

void RewriteSpills(Fn &f, Mach &m) {
  bool vgprSpill = false;
  for (const MTemp &x : m.temps) vgprSpill |= x.spill == kSpillPending && x.cls == kVgpr;
  m.scratchDwords = AssignSlots(m, kVgpr);
  m.laneSlots = AssignSlots(m, kSgpr);
  const bool newRsrc = vgprSpill && m.spillRsrc == kNone;
  if (newRsrc) m.spillRsrc = NewTemp(m, kSgpr, 4, kSpillRsrc);
  const uint32_t lanesBefore = (uint32_t)m.spillLanes.size();
  while (m.spillLanes.size() * 64 < m.laneSlots) m.spillLanes.push_back(NewTemp(m, kVgpr, 1, kSpillLinear));
  // Shader input with the ring table pointer (s[0:1]).
  uint32_t ring = kOFixed | 0;
  for (uint32_t i = 0; i < m.code.size() && m.code[i].op == m_p_startpgm; ++i)
    if (m.code[i].imm == 0 && IsTempOp(m.code[i].defs[0])) ring = m.code[i].defs[0];
  // Spilled phi operands: one reload per (logical predecessor, temporary).
  std::vector<Mach::PhiReload> &pr = m.phiReloads;
  pr.clear();
  for (const MBlock &mb : m.blocks)
    for (uint32_t i = mb.start; i < mb.end && m.code[i].op == m_p_phi; ++i) {
      MInst &mi = m.code[i];
      for (uint32_t k = 0; k < mi.nops && k < mb.nlpred; ++k)
        if (IsTempOp(mi.ops[k]) && m.temps[TempOf(mi.ops[k])].spill == kSpillPending)
          pr.push_back({mb.lpred[k], TempOf(mi.ops[k]), k, kNone, &mi});
    }
  std::stable_sort(pr.begin(), pr.end(), [](const Mach::PhiReload &a, const Mach::PhiReload &b) {
    return a.pred != b.pred ? a.pred < b.pred : a.temp < b.temp;
  });
  auto newReload = [&](uint32_t t) {
    const uint8_t cls = m.temps[t].cls, size = m.temps[t].size; // by value: NewTemp grows temps
    const uint32_t r = NewTemp(m, cls, size, kSpillReload);
    m.temps[r].reloadOf = t;
    return r;
  };
  for (size_t j = 0; j < pr.size(); ++j) {
    Mach::PhiReload &e = pr[j];
    e.reload = j && pr[j - 1].pred == e.pred && pr[j - 1].temp == e.temp ? pr[j - 1].reload : newReload(e.temp);
    e.phi->ops[e.k] = OTemp(e.reload, SubOf(e.phi->ops[e.k]));
  }
  InstrList &out = m.tmp;
  out.clear();
  uint32_t block = 0, anchor = 0;
  auto store = [&](uint32_t t) {
    const uint8_t cls = m.temps[t].cls, size = m.temps[t].size;
    for (uint32_t k = 0; k < size; ++k) {
      MInst mi = Blank(cls == kVgpr ? m_buffer_store_dword : m_v_writelane_b32, block, anchor);
      mi.aux = t;
      mi.ops[0] = OTemp(t, k);
      if (cls == kVgpr) { // vdata, no vaddr, scratch descriptor; offset set by FinishSpills
        mi.ops[2] = OTemp(m.spillRsrc);
        mi.nops = 3;
      } else { // linear VGPR and lane set by FinishSpills
        mi.defs[0] = OTemp(m.spillLanes[0]);
        mi.ndefs = 1;
        mi.ops[1] = kOInline | 128;
        mi.nops = 2;
      }
      out.push_back(mi);
      f.st.spillStores++;
    }
  };
  auto reload = [&](uint32_t t, uint32_t r) {
    const uint8_t cls = m.temps[t].cls, size = m.temps[t].size;
    for (uint32_t k = 0; k < size; ++k) {
      MInst mi = Blank(cls == kVgpr ? m_buffer_load_dword : m_v_readlane_b32, block, anchor);
      mi.aux = t;
      mi.defs[0] = OTemp(r, k);
      mi.ndefs = 1;
      if (cls == kVgpr) {
        mi.ops[1] = OTemp(m.spillRsrc);
      } else {
        mi.ops[0] = OTemp(m.spillLanes[0]);
        mi.ops[1] = kOInline | 128;
      }
      mi.nops = 2;
      out.push_back(mi);
      f.st.spillReloads++;
    }
  };
  // Stores waiting for the end of the block's phis (or, in block 0, for the
  // scratch descriptor and linear VGPRs after the shader inputs).
  std::vector<uint32_t> &deferred = m.spillOrder; // slots are assigned: reused as a list
  deferred.clear();
  size_t next = 0; // phi reloads, by predecessor
  for (uint32_t b = 0; b < m.blocks.size(); ++b) {
    MBlock &mb = m.blocks[b];
    block = b;
    const uint32_t start = (uint32_t)out.size();
    uint32_t term = kNone;
    bool phisDone = false, inputsDone = b != 0;
    for (uint32_t i = mb.start;; ++i) {
      const bool atEnd = i == mb.end;
      if (!phisDone && (atEnd || m.code[i].op != m_p_phi)) {
        for (uint32_t t : deferred) store(t);
        deferred.clear();
        phisDone = true;
      }
      if (!inputsDone && (atEnd || m.code[i].op != m_p_startpgm)) {
        if (newRsrc) {
          MInst mi = Blank(m_s_load_dwordx4, b, anchor);
          mi.defs[0] = OTemp(m.spillRsrc);
          mi.ndefs = 1;
          mi.ops[0] = ring;
          mi.nops = 1;
          mi.flags = kMfOffset;
          mi.imm = kScratchRingOffset;
          out.push_back(mi);
        }
        for (uint32_t k = lanesBefore; k < m.spillLanes.size(); ++k) {
          MInst mi = Blank(m_p_start_linear_vgpr, b, anchor);
          mi.defs[0] = OTemp(m.spillLanes[k]);
          mi.ndefs = 1;
          out.push_back(mi);
        }
        for (uint32_t t : deferred) store(t);
        deferred.clear();
        inputsDone = true;
      }
      if (i == mb.term) { // before the parallel copies (LowerToHw) and the terminator
        for (; next < pr.size() && pr[next].pred == b; ++next)
          if (!next || pr[next - 1].reload != pr[next].reload) reload(pr[next].temp, pr[next].reload);
        term = (uint32_t)out.size();
      }
      if (atEnd) break;
      MInst &mi = m.code[i];
      anchor = mi.pad;
      if (mi.op == m_p_phi || mi.op == m_p_startpgm) {
        if (IsTempOp(mi.defs[0]) && m.temps[TempOf(mi.defs[0])].spill == kSpillPending)
          deferred.push_back(TempOf(mi.defs[0]));
        out.take(m.code, i);
        continue;
      }
      uint32_t from[4], to[4], n = 0;
      for (uint32_t k = 0; k < mi.nops; ++k) {
        if (!IsTempOp(mi.ops[k]) || m.temps[TempOf(mi.ops[k])].spill != kSpillPending) continue;
        const uint32_t t = TempOf(mi.ops[k]);
        uint32_t j = 0;
        while (j < n && from[j] != t) ++j;
        if (j == n) {
          from[n] = t;
          to[n] = newReload(t);
          reload(t, to[n]);
          ++n;
        }
        mi.ops[k] = OTemp(to[j], SubOf(mi.ops[k]));
      }
      out.take(m.code, i); // moves the instruction (mi stays valid)
      for (uint32_t d = 0; d < mi.ndefs; ++d)
        if (IsTempOp(mi.defs[d]) && m.temps[TempOf(mi.defs[d])].spill == kSpillPending) store(TempOf(mi.defs[d]));
    }
    mb.start = start;
    mb.term = term == kNone ? (uint32_t)out.size() : term;
    mb.end = (uint32_t)out.size();
  }
  m.code.swap(out);
  out.clear();
  // Definitions moved: renumber (first definition; reloads of wide
  // temporaries and linear VGPRs have several).
  for (MTemp &x : m.temps) x.pad = 0;
  for (uint32_t i = 0; i < m.code.size(); ++i) {
    const MInst &mi = m.code[i];
    for (uint32_t d = 0; d < mi.ndefs; ++d)
      if (IsTempOp(mi.defs[d]) && !m.temps[TempOf(mi.defs[d])].pad) {
        m.temps[TempOf(mi.defs[d])].def = i;
        m.temps[TempOf(mi.defs[d])].pad = 1;
      }
  }
  for (MTemp &x : m.temps) {
    if (!x.pad) x.def = kNone;
    if (x.spill == kSpillPending) x.spill = kSpillDone;
  }
}

// Final slots into the spill code: scratch byte offsets, linear VGPR + lane.
void FinishSpills(Fn &f, Mach &m) {
  if (m.spillRsrc == kNone && m.spillLanes.empty()) return;
  for (MInst &mi : m.code) {
    const SpillOp op = SpillOpOf(mi);
    if (op == kNotSpill) continue;
    const bool store = op == kStoreV || op == kStoreS;
    const uint32_t s = m.temps[mi.aux].slot + SubOf(store ? mi.ops[0] : mi.defs[0]);
    if (op == kStoreV || op == kLoadV) {
      if (s * 4 > 0xFFF) f.st.spillOffsetOverflow++;
      mi.imm = (uint16_t)((s * 4) & 0xFFF);
      continue;
    }
    if (s / 64 >= m.spillLanes.size()) { // diag: lanes are created for every slot
      f.st.spillErrors++;
      continue;
    }
    const uint32_t lane = OTemp(m.spillLanes[s / 64]);
    if (store) mi.defs[0] = lane;
    else mi.ops[0] = lane;
    mi.ops[1] = kOInline | (128 + s % 64);
  }
  f.st.scratchPeak = std::max<uint64_t>(f.st.scratchPeak, m.scratchDwords);
  f.st.laneSlotsPeak = std::max<uint64_t>(f.st.laneSlotsPeak, m.laneSlots);
#ifdef SIMV5_SPILL_TRACE
  std::fprintf(stderr, "spill: minsts %zu scratch %u lanes %u (%zu vgprs) rsrc %d%c", m.code.size(), m.scratchDwords,
               m.laneSlots, m.spillLanes.size(), m.spillRsrc != kNone, 10);
#endif
}

// Slot contents over the linear CFG (meet: equal or unknown; blocks without
// a computed predecessor wait): a reload must find its temporary's dword in
// the slot its patched instruction addresses. Returns the bad reloads.
uint32_t ValidateSpills(const Fn &f, const Mach &m) {
  (void)f;
  const uint32_t lanes = (uint32_t)m.spillLanes.size(), ns = m.scratchDwords + lanes * 64;
  if (!ns) return 0;
  const uint32_t nb = (uint32_t)m.blocks.size();
  std::vector<uint32_t> state((size_t)nb * ns, kNone), cur(ns);  // cold: diag only
  std::vector<uint8_t> done(nb, 0);  // cold: diag only
  uint32_t errors = 0;
  auto slotOf = [&](const MInst &mi, SpillOp op) -> uint32_t {
    if (op == kStoreV || op == kLoadV) return mi.imm / 4u < m.scratchDwords ? mi.imm / 4u : kNone;
    const uint32_t lt = TempOf(op == kStoreS ? mi.defs[0] : mi.ops[0]), lane = (mi.ops[1] & 0x1FF) - 128;
    for (uint32_t k = 0; k < lanes; ++k)
      if (m.spillLanes[k] == lt && lane < 64) return m.scratchDwords + k * 64 + lane;
    return kNone;
  };
  auto run = [&](uint32_t b, bool count) {
    const MBlock &mb = m.blocks[b];
    bool any = b == 0;
    std::fill(cur.begin(), cur.end(), kNone);
    for (uint32_t p = 0; p < mb.npred; ++p) {
      if (!done[mb.pred[p]]) continue;
      const uint32_t *in = &state[(size_t)mb.pred[p] * ns];
      if (!any) std::copy(in, in + ns, cur.begin());
      else
        for (uint32_t s = 0; s < ns; ++s)
          if (cur[s] != in[s]) cur[s] = kNone;
      any = true;
    }
    if (!any) return false;
    for (uint32_t i = mb.start; i < mb.end; ++i) {
      const MInst &mi = m.code[i];
      const SpillOp op = SpillOpOf(mi);
      if (op == kNotSpill) continue;
      const uint32_t s = slotOf(mi, op);
      if (s == kNone) {
        errors += count;
        continue;
      }
      if (op == kStoreV || op == kStoreS) cur[s] = TempOf(mi.ops[0]) << 3 | SubOf(mi.ops[0]);
      else if (cur[s] != (mi.aux << 3 | SubOf(mi.defs[0]))) errors += count;
    }
    return true;
  };
  for (bool changed = true; changed;) { // fixed point over loops
    changed = false;
    for (uint32_t b = 0; b < nb; ++b) {
      if (!run(b, false)) continue;
      uint32_t *st = &state[(size_t)b * ns];
      if (!done[b] || !std::equal(cur.begin(), cur.end(), st)) {
        std::copy(cur.begin(), cur.end(), st);
        done[b] = 1;
        changed = true;
      }
    }
  }
  for (uint32_t b = 0; b < nb; ++b) run(b, true);
  return errors;
}
} // namespace simv5

// Spilling on hand-built straight-line code: two batches of 300 VGPRs and 130
// SGPRs that are all live at once, a 64-bit SGPR and a 4-dword VGPR across the
// whole program. Checks spill code for both files, slot reuse between the
// batches, register limits, the validators, simulated register / slot / lane
// contents at every read, and the GFX9 encodings. Returns failed-check bits.
uint32_t RunRealisticCompilerSimV5SpillTest() {
  using namespace simv5;
  Mach m;
  Fn f;
  f.info = {};
  f.diag = true;
  auto temp = [&](uint8_t cls, uint8_t size) { return NewTemp(m, cls, size, kSpillNone); };
  auto inst = [&](uint32_t op, uint32_t def, uint32_t a = kONone, uint32_t b = kONone, uint32_t c = kONone,
                  uint32_t d = kONone) {
    MInst mi = Blank(op, 0, 0);
    mi.node = kNone;
    mi.defs[0] = def;
    mi.ndefs = def != kONone;
    mi.ops[0] = a;
    mi.ops[1] = b;
    mi.ops[2] = c;
    mi.ops[3] = d;
    mi.nops = (uint8_t)(d != kONone ? 4 : c != kONone ? 3 : b != kONone ? 2 : a != kONone ? 1 : 0);
    if (IsTempOp(def)) m.temps[TempOf(def)].def = (uint32_t)m.code.size();
    m.code.push_back(mi);
  };
  constexpr uint32_t kV = 300, kS = 130;
  const uint32_t ring = temp(kSgpr, 2);
  m.temps[ring].fixed = 0;
  inst(m_p_startpgm, OTemp(ring));
  const uint32_t mask = temp(kSgpr, 2), quad = temp(kVgpr, 4);
  inst(m_s_mov_b64, OTemp(mask), kOInline | 129);
  uint32_t vacc = kNone, sacc = kNone;
  for (uint32_t batch = 0; batch < 2; ++batch) {
    uint32_t vs[kV], ss[kS];
    for (uint32_t k = 0; k < kV; ++k) inst(m_v_mov_b32, OTemp(vs[k] = temp(kVgpr, 1)), kOInline | (128 + k % 64));
    for (uint32_t k = 0; k < kS; ++k) inst(m_s_mov_b32, OTemp(ss[k] = temp(kSgpr, 1)), kOInline | (128 + k % 64));
    if (batch == 0) inst(m_p_create_vector, OTemp(quad), OTemp(vs[0]), OTemp(vs[1]), OTemp(vs[2]), OTemp(vs[3]));
    for (uint32_t k = 0; k < kV; ++k) {
      const uint32_t a = temp(kVgpr, 1);
      inst(m_v_add_u32, OTemp(a), OTemp(vs[k]), vacc == kNone ? kOInline | 128 : OTemp(vacc));
      vacc = a;
    }
    for (uint32_t k = 0; k < kS; ++k) {
      const uint32_t a = temp(kSgpr, 1);
      inst(m_s_add_u32, OTemp(a), OTemp(ss[k]), sacc == kNone ? kOInline | 128 : OTemp(sacc));
      sacc = a;
    }
  }
  const uint32_t mask2 = temp(kSgpr, 2), last = temp(kVgpr, 1);
  inst(m_s_and_b64, OTemp(mask2), OTemp(mask), OTemp(mask));
  inst(m_v_add_u32, OTemp(last), OTemp(sacc), OTemp(vacc)); // VOP2: src1 is a VGPR
  inst(m_exp, kONone, OTemp(quad, 0), OTemp(quad, 1), OTemp(quad, 2), OTemp(last));
  inst(m_s_endpgm, kONone);
  MBlock b{};
  b.ir = 0;
  b.start = 0;
  b.term = b.end = (uint32_t)m.code.size();
  b.term--;
  b.succ[0] = b.succ[1] = kNone;
  b.flipOf = kNone;
  m.blocks.push_back(b);
  MachineLiveness(f, m);
  AllocateRegisters(f, m);
  uint32_t fail = 0;
  const SimV5Diag &st = f.st;
  if (st.spills == 0 || st.spillsSgpr == 0 || st.spillsSgpr == st.spills || st.spillRounds == 0) fail |= 1;
  if (st.spillStores < st.spills || st.spillReloads < st.spills) fail |= 2;
  if (st.spillFailures || st.spillErrors || st.spillOffsetOverflow || m.spillRsrc == kNone || m.spillLanes.empty())
    fail |= 4;
  uint32_t vgprSpillDwords = 0;
  for (const MTemp &x : m.temps)
    if (x.spill == kSpillDone && x.cls == kVgpr) vgprSpillDwords += x.size;
  if (m.scratchDwords == 0 || m.scratchDwords >= vgprSpillDwords) fail |= 8; // batches share slots
  for (const MInst &mi : m.code) {
    for (uint32_t d = 0; d < mi.ndefs; ++d)
      if (IsTempOp(mi.defs[d]) && m.temps[TempOf(mi.defs[d])].phys == kPhysSpill) fail |= 16;
    for (uint32_t k = 0; k < mi.nops; ++k)
      if (IsTempOp(mi.ops[k]) && m.temps[TempOf(mi.ops[k])].phys == kPhysSpill) fail |= 16;
  }
  if (m.vgprs > kVgprs || m.sgprs > kSgprScratch || ValidateMachine(f, m) != 0) fail |= 32;
  // Straight-line simulation of register, scratch and lane contents.
  std::vector<uint32_t> reg(128 + kVgprs, kNone), scratch(1024, kNone), lanes(kVgprs * 64, kNone);  // cold: self-test only
  auto slotOfReg = [](uint32_t code) { return code < 128 ? code : 128 + (code - kRegVgpr); };
  auto valueOf = [&](uint32_t t, uint32_t k) {
    const MTemp &x = m.temps[t];
    return (x.spill == kSpillReload ? x.reloadOf : t) << 3 | k;
  };
  uint32_t bad = 0;
  for (const MInst &mi : m.code) {
    for (uint32_t k = 0; k < mi.nops; ++k) {
      if (!IsTempOp(mi.ops[k])) continue;
      const uint32_t t = TempOf(mi.ops[k]), sub = SubOf(mi.ops[k]);
      const uint32_t n = sub ? 1 : m.temps[t].size;
      for (uint32_t j = 0; j < n; ++j) bad += reg[slotOfReg(mi.pop[k] + j)] != valueOf(t, sub + j);
    }
    const SpillOp op = SpillOpOf(mi);
    if (op == kStoreV) scratch[(mi.imm / 4) & 1023] = reg[slotOfReg(mi.pop[0])];
    if (op == kStoreS) lanes[(mi.pdef[0] - kRegVgpr) * 64 + (mi.pop[1] - 128) % 64] = reg[slotOfReg(mi.pop[0])];
    if (op == kLoadV) {
      reg[slotOfReg(mi.pdef[0])] = scratch[(mi.imm / 4) & 1023];
      continue;
    }
    if (op == kLoadS) {
      reg[slotOfReg(mi.pdef[0])] = lanes[(mi.pop[0] - kRegVgpr) * 64 + (mi.pop[1] - 128) % 64];
      continue;
    }
    for (uint32_t d = 0; d < mi.ndefs; ++d) {
      if (!IsTempOp(mi.defs[d])) continue;
      const uint32_t t = TempOf(mi.defs[d]);
      if (m.temps[t].spill == kSpillLinear) continue; // lane container: register keeps its identity
      for (uint32_t j = 0; j < m.temps[t].size; ++j) reg[slotOfReg(mi.pdef[d] + j)] = valueOf(t, SubOf(mi.defs[d]) + j);
    }
    if (op == kNotSpill && mi.op == m_p_start_linear_vgpr) reg[slotOfReg(mi.pdef[0])] = valueOf(TempOf(mi.defs[0]), 0);
  }
  if (bad) fail |= 64;
  // Lowering, waits and encodings: v_writelane / v_readlane (VOP3 0x28A /
  // 0x289), scratch MUBUF store / load (opcodes 0x1C / 0x14, offen clear).
  LowerToHw(f, m);
  InsertWaitcnt(f, m);
  AssembleAndHash(f, m);
  const uint32_t *w = reinterpret_cast<const uint32_t *>(m.bytes.data());
  const size_t words = m.bytes.size() / 4;
  uint32_t seen = 0;
  for (size_t k = 4; k < words; ++k) {
    if ((w[k] & 0xFFFF0000u) == 0xD28A0000u) seen |= 1;
    if ((w[k] & 0xFFFF0000u) == 0xD2890000u) seen |= 2;
    if ((w[k] & 0xFFFFF000u) == 0xE0700000u && k > 4) seen |= 4;
    if ((w[k] & 0xFFFFF000u) == 0xE0500000u && k > 4) seen |= 8;
  }
  if (seen != 15 || (w[0] >> 20) != m.scratchDwords) fail |= 128;
  return fail;
}
