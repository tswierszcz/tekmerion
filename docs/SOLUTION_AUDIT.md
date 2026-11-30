# Tekmerion Solution Audit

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
