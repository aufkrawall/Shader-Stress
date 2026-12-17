# ShaderStress llm-wiki Index

| Page | Purpose | Last Verified | Stale Risk |
|------|---------|---------------|------------|
| [overview.md](overview.md) | Architecture, source map, modes, build, tests, invariants | 2026-12-17 | Low |
| [verification.md](verification.md) | Error detection, crash / hang / unfinished-run reports, isolated mode configuration, fault attribution, how to compare detection speed | 2026-12-17 | Low (comparative fault detection unmeasured) |
| [opt-audit.md](opt-audit.md) | Power/heat design: kernel structure, build flags, traffic-rate model, realistic V5 model, RAM/I/O slots, dynamic patterns, rejected approaches | 2026-12-17 | Medium (V5 is the default since 2026-10-07; dynamic-mode detection speed unmeasured; tested settings do not prove exhaustion) |
| [online-leaderboard.md](online-leaderboard.md) | Online scalar-sim leaderboard: architecture, work-proof protocol, threat model, phases | 2026-10-13 | High (under construction) |
| [power-optimization.md](power-optimization.md) | Current targets, no architecture-specific tuning/builds, compiler-sim-only benchmark windows, session procedure and A/B rules | 2026-10-08 | Low |
| [power-ledger.md](power-ledger.md) | Power experiments, provisional rankings, current targets and general tuning rechecks | 2026-10-14 | Medium (P073 V5 spilling: power not measured; P071/P072 user readings only) |
| [debug-tools.md](debug-tools.md) | Debuggers, symbols, crash reports, sanitizer builds, known-good commands | 2026-10-13 | Medium (toolchain paths) |
| [debug-tools-security-audit.md](debug-tools-security-audit.md) | Security/binary-analysis tool inventory + project risk notes | 2026-10-13 | Medium |
| [secret-leak-prevention.md](secret-leak-prevention.md) | Mandatory pre/post-commit secret checks, gitleaks commands, sensitive artifacts | 2026-10-13 | Low |
| [changelog-guidelines.md](changelog-guidelines.md) | How to maintain `CHANGELOG.md` / release notes | 2026-10-03 | Low |
| [log/recent.md](log/recent.md) | Recent changes (newest first) | 2026-12-17 | Low |
| [log/archive/](log/archive/) | Archived log entries and the pre-3.6 optimization history | 2026-10-03 | Historical |
