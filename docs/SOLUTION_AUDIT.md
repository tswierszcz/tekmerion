# Tekmerion Solution Audit

## Audit Update (2026-12-20)

Reviewed on `main` at commit `2f3253f` (PR #132; ~32.4k LOC production Go + ~17.0k LOC tests across `cmd/` and `internal/`). Module dependencies remain minimal (`github.com/mattn/go-sqlite3` only).

### 1. Closure of 2026-12-03 Audit Items

All P0–P3 gaps from the 2026-12-03 audit have been closed:

- **Harness & Oracles (O1–O9):** `internal/harness` now supports static method calls, typed parameter coercion (`#129`), `surface-disclosure` render mode for O2 (`#128`), SLF4J capture binding for O5b (`#131`), `sentinel-bytes` for O4, `{{marker}}` placeholders for O5, and `expose_runtime_type` / benign+breakout probes for O9 (`#122`, `#124`). All nine host-evaluated oracle families (O1–O9) are implemented and tested.
- **OWASP Waves 1–5 Coverage:** `internal/recon/catalogue.json` (`properties-11`) covers 18 observable JVM properties with negative controls (`testdata/controls/`) and 53 labelled corpus entries (`testdata/corpus/`). Held-out pre-fix / post-fix pilots confirmed across Waves 1–5.
- **Reliability, Intake, CLI & Benchmark Infrastructure:** Provider-side `json_schema`, non-`stop` completion retry (`#130`), negation-aware disqualifiers (`tekmerion-decision-rules-5`), CVE/JAR intake (`confirm_cve` / `confirm_and_find_variants`), `OW-3` Ariadne sanitizer vertex cut, `OW-10` scorecard routing + optional second verifier, split CLI (`cmd/tekmerion/{main,pipeline,ledger,tools,bench}.go`), and full benchmark orchestration (`internal/bench`, `bench-run`, `bench-report`, `bench-score`, `bench-spec`, including `located ±1` scoring `#126`) are in place.

### 2. Remaining Pre-Benchmark Focus (`docs/PRE_BENCHMARK_PLAN.md`)

Rather than adding further platform breadth, work is gated on running the 20-library benchmark against Mythos (`docs/BENCHMARK_PLAN.md`). Four focused pre-benchmark increments are tracked in `docs/PRE_BENCHMARK_PLAN.md`:

1. **PB-4 (Hygiene & Test Reliability):** Harden `sandbox.Available()` to probe systemd user-manager reachability so headless environments skip cleanly rather than failing, remove stale git worktrees, ignore `/bin/` and `/.cache/`, and synchronize documentation.
2. **PB-1 (Controlled Concurrency):** Add bounded `-workers` parallelism to `bench-run` (library-level) and `hunt` (wave-level) to bring the 20-library series wall time down from an estimated 20–40 hours.
3. **PB-2 (Benchmark Observability & `-callees` Parity):** Record and report effective per-library `hunt_model` overrides in `SeriesReport` JSON/Markdown, and expose an explicit `recon_callees` (`off` | `guided` | `all`) setting in `tekmerion-bench-series-1`.
4. **PB-3 (`DefaultExperimentSpec` Automation):** Add default experiment specs for `outbound-request` (O3), `unsafe-deserialization` (O4), and `resource-exhaustion` (O7) where harness/oracle primitives already exist, while explicitly documenting hand-spec properties.

---

## Audit Update (2026-12-03)

Reviewed on `main` at commit `5f6fba8` (PR #70, ~19.3k LOC production Go + ~9.0k LOC tests across `cmd/` and `internal/`). All unit tests (`go test ./...`) and `go vet ./...` pass; module dependencies remain minimal (`github.com/mattn/go-sqlite3` only).

### 1. Project State

The full `prepare` → `recon` → `hunt` → `experiment` → `validate` → `export` pipeline has been validated end-to-end on real JVM libraries (`zt-zip 1.12`, `plexus-archiver 3.5` including a second traversal in `DirectoryArchiver` outside the 3.6.0 fix, and `plexus-utils 3.0.15` for `command-execution` at ~\$0.12/chain).

Between PR #35 and PR #70, substantial OWASP/RAPTOR infrastructure (`OW-0`–`OW-11`) landed, with uneven end-to-end wiring:

| Area | Status in code |
|---|---|
| **Implemented and wired** | `OW-0` (catalogue schema 3 + `owasp.json`), `OW-1` (`Oracle` interface: O1 `filesystem-escape`, O2 `canary-disclosure`, O4 `evaluation-sentinel`), `OW-2` (`hunt -sast` + SARIF selector), `OW-5` (`WrapVerbatim` nonce envelope in Recon/Hunt/Validate), `OW-6a/6b` (`internal/harness` + `harness_from: "candidate"`), `OW-7` (`exemplars`), `OW-8a/8b` (disqualifiers and cross-axis contradictions `rules-5`, `hunt -reopen`, `dark` export coverage), `OW-11` (negative space `recon-4` → `hunt-13`), cross-class `witness_paths` and `recon -callees`, `excerpt_id` citations. |
| **Implemented as standalone modules / partially wired** | `OW-9` (`internal/checker`, `internal/semgrep`, `engine/semgrep/rules/`) — unit-tested only, not imported by `cmd/` or any pipeline stage. `OW-10` (`internal/llm/scorecard`) — wired only to the `scorecard` reporting CLI, not to `gateway` routing; no optional second verifier. `OW-4` (`internal/corpus`, `corpus-metrics`) — only 6 labelled entries in `testdata/corpus/` (3 TP, 1 FP, 2 unknown), no `corpus-harvest` and no `testdata/controls/`. |
| **Not yet implemented** | Catalogue still contains only 2 properties (`file-confinement`, `command-execution`) — no Wave 1 property (`file-read-confinement`, `xml-external-entity`, `unsafe-deserialization`) despite O2/O4 oracles existing. No `OW-3` sanitizer cut in Ariadne, no O3/O5/O6/O7 oracles, no provider-side `json_schema`, no CVE/JAR intake (`confirm_cve` / `confirm_and_find_variants`). |

### 2. Evaluation of Assumptions

- **Strengths:** Evidence-first axis separation, host-evaluated assertions in a layered sandbox (`systemd-run` + `prlimit` + `bwrap` + capability probe), durable append-only SQLite ledger with pre-dispatch monetary reservations, and typed harness templates (`OW-6`) instead of arbitrary LLM-generated Java code remain strong architectural foundations.
- **Risks and friction:**
  1. **Meta-infrastructure ahead of coverage and corpus data:** Routing scorecards (requiring ~77 clean observations per cell at default Wilson bounds), checker synthesis, and negative-space pipelines were built while only 2 properties and 6 corpus entries exist.
  2. **Substring-based disqualifiers (`internal/validate/decide.go`):** Matching raw English phrases (`"might "`, `"is benign"`, `"requires chaining"`, `"by design"`) across concatenated claim text is vulnerable to negation false positives (e.g., `"is not benign"`, `"does not require chaining"`) and paraphrase bypasses.
  3. **Pessimistic budget reservation friction:** Worst-case multi-attempt reservations per unit can stall small waves well before actual spend approaches `limit_usd` (observed in `docs/pilots/export-dir-metrics.md`), and prompt-hash pinning invalidates prior states on every prompt revision.

### 3. Concrete Implementation Gaps Found

1. **Unwired packages:** `internal/checker` and `internal/semgrep` are not called from `cmd/tekmerion` or `internal/hunt`.
2. **Harness generator gaps (`internal/harness/render.go`):**
   - Always emits `new Setup.Class(...)` — does not support static method calls (e.g., `ZipUtil.unpack(...)`, `DocumentBuilderFactory.newInstance()`), contradicting the OW-6 design note.
   - Never prints the target call's return value to `stdout` (required by O2 `canary-disclosure`).
   - Does not handle non-archive generic inputs (`raw-file`, `raw-bytes`) or the O4 `evaluation-sentinel` nonce argument / sentinel class on the classpath.
3. **O2/O4 oracle completeness (`internal/experiment/oracle.go`):** O2 checks raw and Base64 forms on `stdout` only, omitting URL-encoded forms and promoted files inside `/case/jail`; O4 lacks a shipped Java sentinel helper class.
4. **Still using `json_object` (`internal/openrouter/client.go`):** No provider-side `json_schema`, leading to repeated prose prompt revisions (`recon-4`, `hunt-13`, `validate-7`). Also a stale error string at `client.go:61` (`"two minutes"` despite `MaxTimeoutSeconds = 600`).
5. **CLI growth and documentation drift:** `cmd/tekmerion/main.go` reached 953 lines with zero tests and duplicated flag/model setup; `README.md` and `docs/OWASP_COVERAGE_PLAN.md` header lag behind PRs #35–#70.

### 4. Prioritized Next Tasks

- **P0 — Close Research Value Gaps (Harness + Wave 1):**
  1. Extend `internal/harness` for static method calls, generic `file`/`bytes` inputs, O2 return-value printing, and O4 sentinel/nonce support; harden O2 (URL-encoding + promoted file checks) and ship the O4 Java sentinel helper; run live OW-6b acceptance (`hunt` → `experiment` with `harness_from: "candidate"` → `validate`).
  2. Add Wave 1 properties (`file-read-confinement`, `xml-external-entity`, `unsafe-deserialization`) to `internal/recon/catalogue.json` with `testdata/controls/<property>/` negative controls, then confirm one held-out GHSA pilot per family.
- **P1 — Reliability & Wiring:**
  3. Add optional provider-side `json_schema` in `internal/openrouter/client.go` while keeping strict local validation.
  4. Expand `testdata/corpus/` to 20–30+ labelled TP/FP entries and add GHSA `corpus-harvest` so `corpus-metrics` and the 10% pivot gate guide priorities.
  5. Wire `internal/semgrep` and `internal/checker` into the CLI/pipeline (or explicitly deprecate unused paths).
- **P2 — Quality & Ergonomics:**
  6. Harden `internal/validate/decide.go` disqualifiers against negations or replace fragile substring scans with structured verifier fields.
  7. Refactor `cmd/tekmerion/main.go` into focused files with CLI tests, fix the timeout message in `openrouter/client.go`, and synchronize `README.md` / `IMPLEMENTATION_PLAN.md`.
- **P3 — Post-Wave-1 & Corpus-Driven Work:**
  8. `OW-3` Ariadne sanitizer cut (only if corpus shows `missing_sanitizer` > 10% of FPs).
  9. Wave 2 properties/oracles (O3 loopback listener, O7 bounded measurement) and CVE/JAR intake (`confirm_cve` / `confirm_and_find_variants`).
  10. Wire `scorecard` routing into `gateway` and add optional second verifier (`OW-10`) once corpus volume supports Wilson bounds.

---

## Baseline Audit (2026-11-29)

Date 2026-11-29. Reviewed on branch `hunt-continue-past-failed-unit` (commit `675b281`, ~20.9k lines of Go across `cmd/` and `internal/`).

## 1. Overall Assessment

**The architecture and implementation are moving in the right direction.** Tekmerion exhibits unusual engineering discipline for an LLM-assisted security tool: it refuses to conflate plausible model prose with verified vulnerability evidence, isolates untrusted target execution, and enforces durable accounting before paid model calls.

At the same time, the repository is at an inflection point between a **mature infrastructure foundation** (durable state, budget admission, strict validation, layered sandboxing, deterministic export) and **practical effectiveness on real JVM libraries**. Recent commits from the `zt-zip` 1.12 pilot (`c5c1e33`, `46c6947`, `db5550a`, `6bb7523`, `f7e2cb0`, `675b281`) show this transition clearly: the main bottlenecks are no longer durability or isolation, but **context construction beyond a single class, model output-format reliability, and moving from checked-in harnesses to generated ones**.

## 2. Key Strengths

1. **Strict Separation of Evidence Axes ("Evidence-First" Design)**
   - Static graph analysis (Ariadne), source-grounded hypothesis generation (`internal/hunt`), isolated runtime reproduction (`internal/experiment`), and adversarial verification (`internal/validate`) are kept independent throughout the pipeline and in the final `export` bundle.
   - `internal/hunt/types.go` (`Output.Validate`) and `internal/validate/types.go` (`Output.Validate`) enforce exact `path`, `sha256`, `line_start`, and `line_end` citations within supplied excerpts, while `validate` strips Hunt's reasoning and explicitly instructs the verifier to try to refute the candidate.

2. **Durable Ledger and Content-Addressed Evidence (`internal/state`)**
   - `internal/state/store.go` (`tekmerion-state-7`) uses SQLite with WAL mode, `FULL` synchronization, foreign keys, and `immediate` write transactions. SQL triggers in `internal/state/schema.sql` enforce append-only `attempts`, `attempt_results`, `artifacts`, and immutable run/task identities.
   - `internal/gateway/gateway.go` and `internal/openrouter/client.go` implement pre-dispatch budget reservations, protected stage allocations for validation and reporting, one-shot `Dispatch` fencing against duplicate replays after a crash, exact fixed-point/rational cost math, and explicit retention of uncertain charges (`ObserveUncertain`).

3. **Layered Host-Evaluated Sandbox (`internal/sandbox`, `internal/experiment`)**
   - `internal/sandbox/sandbox.go` layers `systemd-run --user --scope` (memory, swap, tasks), `prlimit` (CPU, file size, open files, core=0), and `bwrap` (`--unshare-all`, `--clearenv`, `--cap-drop ALL`, read-only system and artifacts). A `capabilities` probe verifies enforcement before any target code runs.
   - Security assertions are evaluated by trusted host code inspecting writable directories after worker termination (`internal/experiment/run.go`), never by trusting the Java harness's own report (`HarnessReport` is used only to classify exceptions).

4. **Reproducibility, Testability, and Low Dependency Footprint**
   - The module depends only on `github.com/mattn/go-sqlite3` (`go.mod`).
   - Deterministic `-offline` and `-replay` modes allow full pipeline and regression testing without live API calls. `go test ./...` passes locally, and `.github/workflows/ci.yml` enforces `gofmt`, `go vet`, `go build ./...`, `go test -race -count=1 ./...`, and `govulncheck`.

## 3. Weaknesses, Friction, and Risks

1. **Fragile Prompt-Driven JSON Formatting Against Strict Rejection**
   - Recent `zt-zip` pilot commits illustrate recurring friction between LLM output quirks and strict schema rejection (`jsonx.Decode` rejecting any unknown field):
     - `hunt-4` (`6bb7523`) had to retry responses where reasoning models placed JSON in the `reasoning` channel with `content: null` and returned arrays instead of strings.
     - `hunt-5` (`f7e2cb0`) had to clarify that only six narrative fields are strings so the model would stop flattening `principal`, `resource`, and `controlled_input` objects.
     - `hunt-6` requires each `conditions` fact to be a falsifiable claim about the code and routes unknowns to `counterarguments`: a condition phrased as an uncertainty ("whether X is unknown") is refuted once an experiment resolves it, which `tekmerion-decision-rules-2` then mislabels as a rejection (seen validating the plexus-archiver zip slip).
     - `validate-3` (`165e4ad`) had to pin `claim` IDs verbatim to `claims_to_assess`.
     - `675b281` had to keep Hunt waves moving after a reasoning model exhausted a 40k output cap inside `reasoning` (`finish_reason: length`).
   - Relying solely on `response_format: {"type": "json_object"}` (`internal/openrouter/client.go`) and ever-longer prose instructions will remain brittle across model upgrades or provider switches.

2. **Single-File Textual Context Expansion in Hunt (`internal/hunt/run.go`)**
   - `buildContext` currently restricts the method pool to the entry's exact class and nested classes compiled from the same source file (`Outer$Inner`, `Outer$1`), ordered by textual `name(args)` and arity heuristics (`orderByReferences`, `descriptorArity`, `callArity`), capped at 16 methods and 64 KiB. Methods on the Ariadne witness paths Recon saved for the unit (`recon.Entry.Witness`) now join that pool from any class with build-verified source, ahead of the textual tail.
   - While this unblocked `zt-zip` (where `ZipUtil$Unpacker` lives in the same file), real-world JVM libraries frequently place path validation, normalization, or I/O helpers in separate classes (`PathValidator`, `FileHelper`, etc.). Without cross-class context expansion (such as bounded `callers`/`callees` queries via Ariadne or cross-file `sourceindex` resolution), Hunt will often hit `deferred` or `blocked` on larger targets.

3. **Manual Stage Chaining and Checked-In Harness Requirement**
   - Executing a full investigation currently requires manually chaining `prepare` -> `recon` -> `hunt` -> `experiment` -> `validate` -> `export` and supplying a hand-written `tekmerion-experiment-1` spec, Java harness, and correction patch (e.g., `testdata/experiments/extractor/experiment.json`).
   - This is appropriate for the initial RH-T4 increment, but the autonomous discovery-to-reproduction loop remains incomplete until JUnit harness generation from `Candidate.Experiment` is implemented.

4. **Single Property Class Coupling and CLI Growth**
   - `internal/recon/catalogue.json` currently defines only `file-confinement`, and `internal/experiment/run.go` evaluates file-confinement directory escapes directly. Adding future vulnerability classes (e.g., SSRF, XXE, deserialization, command execution) will require generalizing the experiment observation/assertion interface so host-side checks are pluggable per property family.
   - `cmd/tekmerion/main.go` (815 lines) duplicates flag-parsing and model/pricing/budget setup across `cmdRecon`, `cmdHunt`, and `cmdValidate`, which will become harder to maintain as orchestration commands grow.

## 4. Recommended Priorities

1. **Complete and Measure the `zt-zip` Pilot End-to-End (RH-T6)**
   - Run the full `recon -> hunt -> experiment -> validate -> export` flow on `zt-zip` with a live model and record concrete metrics: cost per unit, schema-rejection rate, retry rate, and time to reproduction. Avoid adding further state-ledger complexity until end-to-end pilot measurements identify the next real bottleneck.

2. **Adopt Provider-Side `json_schema` (Structured Outputs) Where Supported**
   - Upgrade `internal/openrouter/client.go` to send strict `json_schema` definitions for Recon, Hunt, and Validate outputs on routes that support it (keeping `Output.Validate` as the authoritative local gate), and consider a bounded single-turn format-repair retry or harmless top-level input-echo stripping instead of repeatedly patching prose prompts (`hunt-4` -> `hunt-5`).

3. **Add Bounded Cross-Class Context Expansion in Hunt**
   - Use Ariadne `callees` (already part of the planned contract) or `sourceindex` lookups to fetch a bounded number of cross-class helper methods referenced from the entry path, keeping the existing logged-gap and byte/method caps.

4. **Implement Generated JUnit Harnesses and Generalize Experiment Assertions (RH-T4 Follow-Up)**
   - Build a harness generator that turns `Candidate.Experiment` proposals into compilable, sandboxed JUnit/Java harnesses against the prepared classpath, and abstract the host-side property assertion interface beyond `file-confinement` before adding a second property family to `internal/recon/catalogue.json`.

## 5. Verification Notes

- Verified locally during audit: `go test ./...` passes across all packages.
- Available on host: `bwrap`, `prlimit`, `systemd-run`.
- Not present locally during audit: `/opt/src/ariadne` (`ARIADNE_SRC` integration tests are skipped in this environment, matching GitHub Actions CI behavior).
