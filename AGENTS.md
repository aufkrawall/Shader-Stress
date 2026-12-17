# Agent Instructions

Keep always-on rules here (commit gates, tool and platform precedence, stop conditions) and keep full procedures, style guides, and worked examples in `llm-wiki/`, referenced by path. Do not maintain the same rule in both places; the exception is a highest-stakes commit gate, which may stay here as a compressed checklist so it holds even when no wiki page is loaded.

## Critical workflow

- Windows-first project: prefer PowerShell 7.6, Windows-native paths, and installed project tools; never silently substitute another ecosystem, tool version, or globally installed tool. If declarations conflict or a required tool is unavailable, stop and report instead of working around it!
- If a build, test, or CLI run fails because of harness sandboxing, environment restrictions, or auto-approval denials, adapt the execution (project-local paths, workspace temp directories, approved non-interactive flags) so it runs within those constraints. Never skip tests, weaken checks, or bypass validation because of a sandbox restriction; resolve the execution blocker first. The known Zig cache case is recorded in `llm-wiki/debug-tools.md`.
- After code changes, always run `python build.py` to rebuild all targets!
- Verify the change itself, not just command exit status: prefer a check that would fail without the change; otherwise inspect the artifact directly (it exists and its content, format, or size changed as expected); otherwise read the actual output to confirm the relevant tests or build ran. If none is practical, state what was and was not verified!
- Keep large logs, generated output, traces, dumps, and minified files out of working context unless needed; inspect targeted ranges or summaries and retain full output only as evidence.
- Split up non-trivial tasks into a series of small, self-contained commits (but don't compile every small commit!), not one large commit, so later review stays easy; each commit must independently hold together and pass verification and secret-leak checks.
- Always git commit after code changes!
- Before committing, run ALL tests and ensure they pass: `python tests/run_tests.py --stress --sanitize`!
- Sanitizer builds catch UB and memory errors before they reach release.
- Before committing, review the diff and verification results and follow the commit-message convention below.
- Commit completed code changes with plain git commands only: `git status`, `git add -A`, review `git status --short` and `git diff --cached --stat` for unintended or sensitive files, run the staged secret check, `git commit -m "<message>"`, then run the post-commit check from `llm-wiki/secret-leak-prevention.md`!
- Every agent-created commit must pass the mandatory pre-commit and post-commit secret-leak checks in `llm-wiki/secret-leak-prevention.md`; never push a commit that has not passed the post-commit check.
- Do not push to cloud unless explicitly requested, generally just commit locally!
- Maintain the root `CHANGELOG.md` using `llm-wiki/changelog-guidelines.md`: record changelog-worthy task-owned changes in the `## Unreleased` section before committing.
- Always consult `llm-wiki/` for code, bug, build, test, config, debugging, or behavior work!
- Keep `llm-wiki/` linted / quality-checked and updated when durable project knowledge changes!
- Always update `llm-wiki/` after code changes!
- Mistrust code, code annotations and llm-wiki! Each of them might be stale or outdated! Come to your own conclusion and act based on that!
- When fixing a bug or implementing a feature, generally always add new regression test units, or adjust existing ones!
- When fixing a bug or implementing a feature, generally always increase or improve debug logging to make bug diagnosis easier!

## Shell and platform

- Identify the execution environment once per session before running shell commands (native Windows with `pwsh`, legacy PowerShell 5.1, Git Bash/MSYS2/Cygwin, WSL2, Linux, macOS); prefer what the harness declares, otherwise check cheaply (`$PSVersionTable.PSVersion`/`.PSEdition`, `uname -s`, `$MSYSTEM`, `$WSL_DISTRO_NAME`), and use that shell's syntax, quoting, and path format consistently.
- On Windows prefer `pwsh` 7+ and never drop to `powershell.exe` 5.1 when `pwsh` exists. If only 5.1 is available, write 5.1-compatible commands (no `&&`/`||` chains, no ternary or null-coalescing operators, explicit `-Encoding` on file writes) instead of installing tools. Keep repository scripts compatible with the PowerShell version the project declares.
- Never pass large or multi-line content through a shell command line: harnesses, especially on native Windows and MSYS2/Git Bash, may silently truncate long commands (sometimes at only a few KB) or strip backslashes. Write files and multi-line scripts with the file-write/edit tools, then run them with a short command; prefer the edit tool over `sed -i` or inline regex replacement for backslash- or quote-heavy text, and verify the written content.

## Commit messages

- One summary line (imperative or noun phrase, <= ~100 characters) naming the user-visible effect; optional blank line plus `-` bullet body for details and the tests that were run.
- When committing, use a concise title plus a short bullet-point body for non-trivial changes stating what changed and why.
- No absolute user paths, local user names, secrets, or raw log excerpts in messages. Author and committer are `aufkrawall <aufkrawall@users.noreply.github.com>` (user instruction 2026-12-17); do not override them in the repository's git config.

## Changelog and release notes

- Describe the observable issue, behavior change, compatibility effect, or capability first; keep internal implementation detail secondary.
- Prefer concise bold lead-in anchors and the changelog categories (New, Improved, Fixed, Changed, Removed, Security) so entries remain highly scannable.
- Keep GitHub release notes aligned with the changelog section of the same release.
- Do not claim power/heat improvements without stating how they were established (measured watts on a named CPU, `--perf-stats` throughput) or marking them as expected/unmeasured.

## Secret leak prevention

- Treat secret safety as a commit gate, not an optional security-audit task.
- Before committing, inspect staged/untracked task-owned files, the staged patch, and the planned commit message; run the local secret scanner (see `llm-wiki/secret-leak-prevention.md`) when available.
- After committing, inspect the exact created commit including patch and metadata, and run commit/history secret scanning when available.
- If scanners are unavailable, perform the documented manual fallback; scanner absence never means the check may be skipped.
- Stop before push on any suspected leak. Remove/redact it, rewrite affected local commits as appropriate, and rotate/revoke real credentials according to project policy.
- Never reproduce full discovered secrets in logs, reports, changelogs, issues, PRs, or commit messages.

## Engineering rules

- Prefer root-cause fixes over workarounds; do not hide, ignore, weaken, or paper over failures!
- Perform thorough thinking about actual root causes of crashes and other issues for proper fixes!
- If the result after thorough thinking is that proper fixes require bigger changes, they generally should be implemented!
- Do not just mitigate fallout, take the hard route of proper and solid root cause fixes!
- Do not use sleeps, wait tables, polling delays, or timing bandaids as crash/race fixes!
- Do not introduce nor accept racy, timing-sensitive, or fragile behavior!
- Preserve intended features, compatibility guarantees, performance characteristics (power draw and heat are the product), and public contracts unless the requested change intentionally alters them.
- Keep behavioral diffs focused; do not mix unrelated formatting, generated churn, cleanup, or opportunistic refactors when they can be separated.
- When designing new code, prefer deep modules: a small interface hiding substantial behavior, tested through that interface. Avoid pass-through layers and abstractions with only one implementation unless a second adapter (e.g. a test fake) actually exists. Apply this to new or explicitly requested refactoring work, not as a reason for unrequested restructuring, and not to the intentional per-ISA kernel backends behind the single non-inlined dispatcher.
- Keep source files roughly 600-800 lines maximum; split up files when needed!
- Keep the repository layout: sources under `src/<area>/` (core, workloads, engine, app, launcher), headers included as `"<area>/<file>.h"` (`-Isrc`), scripts in `scripts/`, docs in `docs/`, resources in `resources/`, toolchains in git-ignored `toolchains/`; nothing new in the repo root unless it is a top-level project file.
- Treat dumps, logs, media, captures, credentials, private keys, tokens, symbols, and user data as sensitive!
- Do not commit secrets, dumps, logs, captures, private-symbol PDBs, large generated artifacts, user names or private user data!

## Non-negotiable project constraints

- Do not disable features to avoid fixing bugs!
- Regression unit tests, smoke tests etc. must not run the actual stresstest workloads, we do not want our program to cause heat and system load during development! The only exception are the bounded `--stress` smoke runs in `tests/run_tests.py` (seconds, <= 2 worker threads, 64 MiB RAM test, 16 MiB I/O file); never add full-thread or long-running stress to tests.
- `RunRealisticCompilerSim_V3` (`src/workloads/WorkloadRealistic.cpp`) is user-pinned by a source-hash test: change it only for correctness (e.g. UB) and only when the golden checksum proves bit-identical output. Since 2026-10-07 the default `scalar-sim` is the V5 model (`WorkloadRealisticV5*.cpp`); V3 runs only in the `x64-zig-v3-simv3` comparison build.
- "Continue power draw optimization" (or any power/heat tuning of workloads, compilers or flags): follow `llm-wiki/power-optimization.md` and record every experiment, one change each, in `llm-wiki/power-ledger.md`.
- Power measurements for the current goal must use the GUI-equivalent benchmark job mix with only compiler-sim/compute threads (all 16 on the reference CPU), zero decompression workers, RAM and I/O disabled. Select `--mode benchmark` and the intended ISA explicitly; use bounded `--power-window 23` runs (8 s warm-up + 15 s measurement), never longer workloads or steady-mode proxies. Individual runs longer than 8+15 s are a waste of time (user instruction 2026-10-06). Session procedure (user instruction 2026-10-07): a conclusive comparison is 5 paired runs per binary, decided by the paired 95% CI (no single-run or fixed-watt-tolerance verdicts), and one session compares at most a baseline plus 2 candidates (<= 345 s planned load, enforced by `power_measure.py`; `--allow-long-session` only when the user asks). Never run 20-minute probe batches: split comparisons into small sessions. Runs with more than 10% foreign CPU during the window are rejected and repeated automatically. Recheck promising or close historical short-only results; large-loss variants may be deprioritized, not relabeled as benchmark-tested. Preserve the normal GUI benchmark's 180 s scoring contract; power windows produce no benchmark score/hash.
- Every compute result must stay bit-reproducible (strict IEEE FP, no `-ffast-math`, kernels behind one non-inlined dispatcher): the redundant cross-core verification depends on it.

## Build, diagnostics, and tests

Regression coverage and diagnosability are first-class deliverables, not optional polish.

- On Windows, run every CLI mode (`--self-test`, `--repro`, `--perf-stats`, power runs) through `ShaderStress.com`, never `ShaderStress.exe` with arguments: the GUI binary pops a blocking message box on the user's desktop.
- Fix pre-existing, as well as newly introduced LSP errors/warnings along they way!
- We are paranoid about having sufficient regression tests, better too many than too few!
- For every bug fix or behavioral correction, explicitly assess both regression coverage and diagnostics even when existing tests pass. Strongly prefer a focused automated regression test that fails before the fix and passes after it.
- Add focused regression tests where possible, especially tests that would have failed before the fix!
- Unit tests live in the binary (`--self-test`, `src/app/SelfTest.cpp`) and in `tests/run_tests.py`; extend them rather than adding ad-hoc scripts.
- If additional regression coverage or diagnostics are deliberately not added for a non-trivial behavioral change, state the reason.
- Do not add sleeps or timing assumptions to tests!
- Never wait for a command by polling its output for an expected text (`until grep ...; sleep`): a wrong pattern keeps waiting long after the command is done (happened 2026-12-17: 2 minutes of tests, 7 minutes of waiting). Wait for the process itself: run it in the foreground with a timeout, or in the background and continue on its completion notice. Reference times on the 5700X: full build about 5 minutes, one target 30-40 s, all tests with `--stress --sanitize` about 2 minutes; if something takes much longer, look at it instead of waiting on.
- While iterating, build one target and run only the affected tests (`python tests/run_tests.py --only <name part>`); run the full build and the full suite once, before committing.
- Check whether touched/new code has sufficient unit coverage, and add new test units accordingly!

## Debugging and logging

- We are paranoid about having sufficient debug logging!
- Add additional debug logging when it helps diagnose issue root causes, state transitions, failure modes, unexpected runtime conditions, or future regressions! Keep diagnostics non-secret, low-overhead, and economical to consume (human- and token-efficient): single-line entries with stable prefixes; log each distinct event once; rate-limit repeats with counters and summaries; cap collections and truncate long values (first few items plus totals, sizes/hashes instead of full bodies); keep verbose detail behind an explicit flag. Preserve useful debug information when compatible with release policy.
- Ensure builds preserve useful debug symbols etc. so crash dumps contain actionable information!
- Inspect relevant dumps, logs, traces, symbols, and produced artifacts when they can establish the reported failure or its root cause.
- Prefer project-documented debugger and symbol-path guidance (`llm-wiki/debug-tools.md`).
- When `tools/discover-debug-tools.ps1` and `debug-tool-manifest.json` exist on Windows, use the manifest as machine-specific path evidence instead of duplicating SDK/MSVC discovery logic. Do not commit the manifest.
- Verify tool availability before relying on documented paths. Treat hardcoded paths as examples unless the repository declares them mandatory.
- Do not mutate global debugger flags, registry/system settings, binaries, symbols, drivers (PawnIO scripts!), or persistent environment state unless explicitly requested and justified.

## Test apps and computer use

- Prefer scripted, API-, CLI-, or harness-driven verification, including scripted input and screenshots, over interactive computer use; computer use remains allowed when GUI interaction itself is what must be verified.
- Keep agent runs and designed tests as headless and non-disruptive as possible without reducing test fidelity: prefer headless/offscreen modes, virtual displays, or windowless harnesses so no visible window appears and nothing steals desktop focus from the user. Use visible, headed windows only when real windowing, rendering, focus, DPI, or OS-level GUI interaction itself must be verified, and keep any unavoidable disruption brief.
- Keep runs short and bounded: start with a brief duration, extend only when evidence requires it, give every started process an explicit stop condition, and never leave test apps running longer than needed.
- Own the full lifecycle: shut down everything started, including child processes, when done or on failure, then confirm nothing lingers in the background.
- Start interdependent apps in dependency order and let each signal readiness (open port, created file, health check, visible process state) before starting the next; use only a brief stagger when no such signal exists.

## `llm-wiki/` workflow

- `llm-wiki/` is canonical LLM-maintained derived memory, not the sole source of truth.
- For substantial work, start with `llm-wiki/index.md`, read only relevant topic pages, then read `llm-wiki/log/recent.md` for active/stale-risk areas.
- Read archives only when historical context is needed or explicitly linked.
- For trivial localized edits, skip broad wiki loading unless the area is unfamiliar or stale-risk is likely.
- If `llm-wiki/` is missing during substantial work, create `index.md`, `overview.md`, and `log/recent.md` by inspecting repo structure, build/test entry points, config, docs, and workflows.
- Mistrust wiki claims until verified against code (but mistrust code too!), tests, build scripts, config, or observed behavior.
- Prefer updating existing pages over creating new ones; create new pages only for reusable topics.
- Keep topic pages focused on current best understanding; put chronology, partial investigations, and temporary notes in `llm-wiki/log/recent.md`.
- Mark uncertainty explicitly as open question, stale-risk, or unverified claim.
- Do not dump raw logs or long command output unless it establishes durable knowledge.
- Update the wiki when durable knowledge changes: architecture, behavior, build/test/package/deploy/debug workflows, bugs/root causes, invariants, conventions, rejected approaches, follow-ups, or code style.
- Do not update the wiki for trivial edits with no future-useful context.
- `llm-wiki/debug-tools.md` contains additional available debug commands and tool paths; `llm-wiki/debug-tools-security-audit.md` is the security/binary-analysis inventory.
- `llm-wiki/index.md` is a compact routing table with page link, purpose, last verified date, and stale-risk.
- Durable topic pages should include summary, source anchors, invariants, diagnostics/failure modes, open questions/stale-risk, and last verified details.
- `llm-wiki/log/recent.md` is newest-first rolling memory; archive older entries (`llm-wiki/log/archive/`) when it gets too long.
- After both wiki updates and code changes, perform a semantic quality check for contradictions, stale claims, duplicates, orphan pages, broken links, missing source anchors, and merge/delete/archive candidates.
