# Pre-Benchmark Readiness & Next-Phase Plan

Date: 2026-12-20. Baseline: `main` at commit `2f3253f` (PR #132; ~32.4k LOC production Go + ~17.0k LOC tests, single external dependency `github.com/mattn/go-sqlite3`, 18 observable catalogue properties across oracles O1–O9, 53 corpus entries).

## 1. Strategic Direction

All P0–P3 gaps from the 2026-12-03 audit (`docs/SOLUTION_AUDIT.md`) have been closed and confirmed on real pre-fix / post-fix JVM pilots. The platform foundation (evidence-first axis separation, durable SQLite ledger with pre-dispatch budget fencing, layered host-evaluated sandbox, typed harness generation, O1–O9 oracles, sink-aware scan planning) is mature enough for large-scale empirical evaluation.

**Core rule for the next phase:** stop expanding platform breadth (no new oracles, no new meta-infrastructure) until the 20-library benchmark against Mythos (`docs/BENCHMARK_PLAN.md`) produces real whole-library measurements. Every increment below exists strictly to unblock, accelerate, or make that benchmark fair and interpretable; everything else is explicitly deferred behind the benchmark data gate.

## 2. Increments (`PB-1` – `PB-6`)

Each increment is 1–2 focused PRs keeping `go vet ./...` and `go test -race ./...` green.

---

### PB-1 — Controlled concurrency for `bench-run` and `hunt` ✅ (implemented)

**Problem:** Everything in `internal/bench/run.go`, `internal/bench/scan.go`, and `internal/hunt/run.go` runs strictly sequentially (one library, one wave, one Hunt unit, one experiment at a time). At 20 libraries × USD 20 (~140 Hunt units per library at ~USD 0.14/unit ≈ 2,800 paid calls plus experiments and validations), a sequential series takes an estimated **20–40 hours** of wall time.

**Scope:**
1. **Library-level parallelism in `bench-run` (first, lowest risk):**
   - Add `-workers N` (default `1`, bounded `1..8`) to `tekmerion bench-run` (`cmd/tekmerion/bench.go`, `internal/bench/run.go`).
   - Run independent libraries concurrently in a bounded worker pool. Each library already owns its own subdirectory (`<out>/<lib>/`), its own SQLite ledgers, and its own library budget, so there is zero cross-library write contention.
   - Preserve fail-fast semantics: `ErrHuntRefused` cancels the shared context so in-flight libraries stop cleanly without wasting budget; per-library log lines carry the library prefix and write through a synchronized writer.
2. **Unit-level parallelism within a `hunt` wave (second, for single-library latency):**
   - Add `-workers N` (default `1`, bounded `1..8`) to `tekmerion hunt` (`cmd/tekmerion/pipeline.go`, `internal/hunt/run.go`) and optional `hunt_workers` in `tekmerion-bench-series-1`.
   - Keep budget admission, task leasing, and settlement serialized through SQLite WAL + `IMMEDIATE` transactions (`internal/state`), while OpenRouter HTTP completions and local triage run concurrently across independent units in the wave.
   - Verify pessimistic budget reservation behavior under concurrency (a wave must halt cleanly once available money drops below a unit's conservative bound, without over-admitting).

**Acceptance:**
- `go test -race ./internal/bench ./internal/hunt ./internal/state ./internal/gateway` passes with concurrent worker tests (`N=4`), including `ErrHuntRefused` cancellation, budget exhaustion mid-wave, and resumability after partial completion.
- Wall-time reduction verified on a multi-library `-offline` run and a 2-library canary paid run.

---

### PB-2 — Benchmark observability and `-callees` context parity ✅ (implemented)

**Problem:** Two hidden variables currently affect benchmark interpretability:
1. `internal/bench/run.go` supports per-library `hunt_model` overrides (e.g., GLM fallback when Sonnet refuses a vulnerability class), but `internal/bench/report.go` does not display the effective `hunt_model` per library or CVE.
2. `internal/bench/run.go` (`Runner.recon`) always invokes `recon -offline` **without** `-callees`, leaving `internal/recon/callees.go` (564 LOC of cross-class helper/sanitizer closure) completely unused in the benchmark.

**Scope:**
1. **Record and report effective `hunt_model`:**
   - Persist the resolved Hunt model config/identifier on `CVERun` and `ScanRun` (or `LibraryRun`) in `internal/bench/run.go` / `internal/bench/scan.go`.
   - Surface it in `SeriesReport` JSON (`LibraryReport.HuntModel` / `CVEReport.HuntModel`) and in `WriteMarkdown` (`internal/bench/report.go`), flagging any library that overrode the series default.
2. **Explicit `recon_callees` option in `tekmerion-bench-series-1`:**
   - Add `recon_callees` (`"off"` | `"guided"` | `"all"`, default `"off"`) to `Series` (with optional per-library override) in `internal/bench/series.go`.
   - When enabled, pass `-callees` during `Runner.recon` (or for guided properties) and record the setting in `LibraryRun` and `SeriesReport`.
   - Run a small 2–3 library A/B comparison (offline context/runtime cost + 1 paid canary) before freezing the 20-library series setting.

**Acceptance:**
- `bench-report` JSON and Markdown golden tests verify model-override visibility and `recon_callees` provenance.
- Existing series files without `recon_callees` remain valid and backward-compatible.

---

### PB-3 — Close high-value `DefaultExperimentSpec` gaps for full-scan automation ✅ (implemented)

**Problem:** `DefaultExperimentSpec` (`internal/bench/spec.go`) covers 11 of 18 properties (O1, O2, O5a–f, O9). The remaining 7 properties (`outbound-request`, `unsafe-deserialization`, `expression-injection`, `resource-exhaustion`, `trust-verification`, `credential-check`, `crypto-misuse`) have no default spec, so full-scan candidates in those classes are recorded but never automatically experimented or validated — directly depressing `proven` / `extra_confirmed` on common JVM bug classes.

**Scope:**
1. **Add default specs where harness/oracle primitives already exist:**
   - `outbound-request-1` (O3 `loopback-listener`): benign non-network/safe string vs loopback URL payload bound to `{"ref": "endpoint"}` (or default marker path), verifying candidate harness declares `endpoint` or takes a URL string argument.
   - `unsafe-deserialization-1` (O4 `evaluation-sentinel`): leverage the `sentinel-bytes` input mode already implemented in `internal/harness/render.go` (`normal` = benign serialized string `"benign"`, `candidate` = `"sentinel"`).
   - `resource-exhaustion-1` (O7 `bounded-measurement`): support default scaled spec when the candidate's harness uses `scaled_int` (or `MeasureAllocation`), paired with explicit refusal logging when the candidate harness does not support scaling.
2. **Explicitly document non-defaulted properties:**
   - Keep `expression-injection` (target-specific EL syntax), `trust-verification` (O6 TLS/JWT), `credential-check` (O6), and `crypto-misuse` (O8) as organiser/hand-spec properties unless a concrete CVE in the 20-library set justifies a generic template — avoid brittle default payloads that create noisy false negatives.

**Acceptance:**
- Unit tests in `internal/bench` validate generated specs via `spec.Validate()`.
- Real-Java control tests confirm each new default spec produces `property_violated` on a weak fixture and `property_held` on the corresponding `testdata/controls/<property>/` control.

---

### PB-4 — Test reliability, repository hygiene, and documentation sync ✅ (implemented)

**Problem:**
- `sandbox.Available()` (`internal/sandbox/sandbox.go`) checks only `exec.LookPath` for `systemd-run`, `systemctl`, `prlimit`, and `bwrap`, not whether a systemd user manager is actually reachable. In headless containers or sandboxes without a user D-Bus session, all 6 sandbox integration tests (e.g., `TestO6SandboxedCredential` in `internal/experiment/o6_credential_test.go:149`) fail instead of skipping cleanly.
- Documentation has drifted behind PRs #71–#132 (`README.md`, `docs/SOLUTION_AUDIT.md`, `docs/OWASP_COVERAGE_PLAN.md` header).
- Two stale git worktrees exist in `.claude/worktrees/`, and `bin/` is untracked and missing from `.gitignore`.

**Scope:**
1. **Harden `sandbox.Available()` (`internal/sandbox/sandbox.go`):**
   - After `exec.LookPath`, verify user-manager connectivity (e.g., a fast check via `systemctl --user is-system-running` or `systemd-run --user --scope true` with a short timeout) and return a clear `systemd user manager unavailable` error when D-Bus/user-scope is absent.
   - Ensure `sandbox.Probe` still records missing/unreachable capabilities explicitly (never silently passes), while test guards (`if err := sandbox.Available(); err != nil { t.Skip(err) }`) skip cleanly when no user bus exists.
2. **Repository cleanup:**
   - Remove stale worktrees (`git worktree remove` for `.claude/worktrees/confident-mayer-723d85` and `.claude/worktrees/hunt-wide-class-context-budget-687e74`) and prune refs if already merged.
   - Add `/bin/` and `/.cache/` to `.gitignore`.
3. **Documentation sync:**
   - Update `README.md` to remove obsolete Wave-1 / `properties-3` / `hunt-6` / "no real OpenRouter call" statements and reflect the current 18-property, O1–O9, `bench-*` state.
   - Append a 2026-12-20 audit update to `docs/SOLUTION_AUDIT.md` (preserving the 2026-12-03 and 2026-11-29 baseline sections).
   - Sync the status header of `docs/OWASP_COVERAGE_PLAN.md` with Waves 1–5.

**Acceptance:**
- `go test -race ./...` passes cleanly both on a full host (running sandbox tests) and in a headless/no-D-Bus environment (skipping sandbox tests cleanly without failure).
- `git status` and `git worktree list` are clean.

---

### PB-5 — Execute the 20-library benchmark & harvest wild-scan corpus data (Measurement Gate)

**Goal:** Shift from building the tool to measuring it end-to-end against Mythos and collecting genuine whole-library precision/recall data.

**Steps:**
1. **Freeze packages & run free preflight (`bench-run -offline`):**
   - Validate builds, Ariadne indexing, `scanplan` routing (`entries`, `routed`, `sinks`, `planned_units`), exemplar hold-outs, and projected USD spend across all 20 libraries.
   - Fix any package build/recipe issues before spending model budget.
2. **Canary paid batch (3–5 libraries):**
   - Run paid `bench-run -only <lib1> -only <lib2> ...` with PB-1 concurrency enabled.
   - Inspect wall time, schema-rejection rate, `hunt_model` refusal rate, `DefaultExperimentSpec` reproduction rate, and `selection` misses before committing the remaining 15–17 libraries.
3. **Full 20-library paid run + Mythos SARIF scoring:**
   - Run remaining libraries, ingest Mythos SARIF, run `bench-report`, and publish `docs/pilots/benchmark-20-metrics.md`.
   - Run the planned 5-CVE variance repeat (`docs/BENCHMARK_PLAN.md` §6).
4. **Harvest wild-scan corpus entries:**
   - Adjudicate and record real full-scan candidates (both confirmed extras and genuine wild-scan false positives) into `testdata/corpus/` so `corpus-metrics` measures real open-library precision rather than predominantly post-patch controls (currently 29/33 FPs are `missing_sanitizer` from control/fix pairs).

**Exit Criteria:**
- `docs/pilots/benchmark-20-metrics.md` published with full stage-loss breakdown (`selection` / `hunt` / `experiment` / `validate`), cost/wall-time comparison, and adjudicated extras.
- `testdata/corpus/` expanded with real full-scan TP/FP entries and updated `corpus-metrics` baseline.

---

### PB-6 — Post-Benchmark Data-Driven Backlog (Deferred until PB-5 completes)

Do **not** implement these before PB-5 metrics show they exceed the >10% impact threshold:

| Candidate work | Trigger from PB-5 data |
|---|---|
| Add missing `sanitizers` in `catalogue.json` (`command-execution`, `resource-exhaustion`, `query-injection`, `crypto-misuse`) | Wild-scan FPs in those properties are >10% `missing_sanitizer`. |
| Expand `engine/semgrep/rules/` & `third_party/raptor-rules/` — or formally deprecate | `selection` misses >10% of CVEs due to static reachability/sink gaps that Semgrep taint rules close. |
| Wire `scorecard` cheap-model routing into `hunt` (where >90% of spend occurs) | Corpus volume reaches Wilson-95% trust bar (~77 clean obs/cell) and cost/library becomes the primary bottleneck. |
| Replace English substring disqualifiers in `internal/validate/decide.go` with structured verifier fields | Wild-scan validation shows measurable false disqualifications or paraphrase bypasses. |
| Refactor oversized core files (`internal/hunt/run.go` 1103 LOC, `internal/experiment/run.go` 998 LOC, `internal/bench/run.go` 855 LOC) | Split opportunistically during post-benchmark feature PRs; avoid churn-only refactors beforehand. |

---

## 3. Execution Order

1. **PB-4** (quick hygiene + test skip fix — ~0.5 day, keeps CI/local testing rock-solid before touching concurrency).
2. **PB-1** (library-level `-workers` in `bench-run`, then wave-level `-workers` in `hunt`).
3. **PB-2** (`hunt_model` reporting + `recon_callees` config knob).
4. **PB-3** (high-value `DefaultExperimentSpec` additions for O3 / O4 / O7 as needed by the 20-library set).
5. **PB-5** (20-library offline preflight → 3–5 lib canary → full paid benchmark + Mythos scoring + wild-scan corpus harvest).
6. **PB-6** (re-prioritize strictly from PB-5 metrics).
