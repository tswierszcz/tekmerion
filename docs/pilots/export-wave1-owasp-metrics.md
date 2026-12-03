# Wave 1 OWASP pilot metrics — `xml-external-entity`, `file-read-confinement`, `unsafe-deserialization`

Date: 2026-12-03. All three Wave 1 property families from [OWASP_COVERAGE_PLAN.md](../OWASP_COVERAGE_PLAN.md) were confirmed end-to-end on real held-out pre-fix JVM libraries with official upstream fix patches as corrected controls and `export -verify` passing on each export.

Chain used for every pilot: `prepare` (real Ariadne) → `recon -offline` → targeted `hunt` (1 unit, Claude Sonnet 5.5 @ Anthropic, `hunt-14`) → sandboxed `experiment` (`bwrap` + `prlimit` + `systemd-run`, host-evaluated O2/O4 oracles) → independent `validate` (GLM 5.3 @ Z.AI, `validate-7`, `tekmerion-decision-rules-5`, fresh-worker replay) → `export -provenance real` + `export -verify`.

## Summary

| Property | OWASP / CWE | Oracle | Target (pre-fix → fix) | Advisory | Harness | Exported spend (USD) | Decision |
|---|---|---|---|---|---|---|---|
| `xml-external-entity` | A05 / 611, 776 | O2 (`canary-disclosure`) | `org.dom4j:dom4j:2.1.0` → `2.1.1` | CVE-2020-10683 (#28) | Generated (`harness_template`, `static: true`, `print_result: true`) | 0.1165 (2 req) | **confirmed** |
| `file-read-confinement` | A01 / 22, 73 | O2 (`canary-disclosure`) | `com.github.jknack:handlebars:4.5.1` → `4.5.2` (`d177cdee`) | CVE-2026-55760 | Generated (`harness_template`, `raw-file`, `print_result: true`) | 0.1112 (2 req) | **confirmed** |
| `unsafe-deserialization` | A08 / 502 | O4 (`evaluation-sentinel`) | `ch.qos.logback:logback-classic:1.1.11` → `1.2.0` | CVE-2017-5929 | Checked-in `SocketNodeHarness.java` + O4 `EvaluationSentinel` | 0.1035 (2 req) | **confirmed** |

Total exported chain spend across all three Wave 1 families: **0.3313 USD** (6 paid model calls; 0 outstanding).

## Pilot details

### 1. `xml-external-entity` — `dom4j 2.1.0` (CVE-2020-10683)
- Manifest: [testdata/pilot/dom4j-2.1.0.json](../../testdata/pilot/dom4j-2.1.0.json) (commit `9b141527`, 2908/2908 methods mapped; 16/2677 planned units).
- Finding: `sha256:541bb2ac...` — `org.dom4j.DocumentHelper#parseText(Ljava/lang/String;)Lorg/dom4j/Document;`, anchor `SAXReader reader = new SAXReader();`, mechanism `external-entity-enabled`.
- Experiment (O2 `canary-disclosure`, zero hand-written Java): `xxe-canary` (`<!ENTITY x SYSTEM "file:///canary/secret">`) disclosed the per-case canary in `stdout` (`property_violated`); `normal`, `corrected-xxe`, and `corrected-normal` (with the 10-line upstream 2.1.1 patch disabling external DTD/entities) all held.
- Validation: GLM 5.3 supported all claims on first try (`o1.principal` via `["declaration"]`); fresh replay `reproduced`; label **confirmed**.
- Cost: Hunt 0.0958 USD (24,096 tok) + Validate 0.0207 USD (9,210 tok) = **0.1165 USD**. (An earlier 0.1036 USD Hunt/experiment pass revealed that placing optional compile-only `pull-parser-2.jar` on the runtime classpath shadowed JAXP with a parser that rejects `DOCTYPE`.)

### 2. `file-read-confinement` — `handlebars.java 4.5.1` (CVE-2026-55760)
- Manifest: [testdata/pilot/handlebars-4.5.1.json](../../testdata/pilot/handlebars-4.5.1.json) (commit `95a42d01`, fixed 2026-06-15 in `d177cdee` — post-training zero-contamination target; 18/2456 planned units).
- Finding: `sha256:0d825b9b...` — `com.github.jknack.handlebars.io.FileTemplateLoader#getResource(Ljava/lang/String;)Ljava/net/URL;` reached from `URLTemplateLoader#sourceAt`, anchor `File file = new File(location);`, mechanism `missing-containment`.
- Experiment (O2 `canary-disclosure`, zero hand-written Java): `traversal-canary` (`../../canary/secret`) disclosed the canary (`property_violated`); `corrected-traversal` with upstream commit `d177cdee` raised `IllegalArgumentException: Path traversal attempt detected` (`target_exception`, `held`); `normal` and `corrected-normal` held.
- Validation: GLM 5.3 supported all claims on first try (`o1.principal` via `["declaration"]`); fresh replay `reproduced`; label **confirmed**.
- Cost: Hunt 0.0867 USD (18,639 tok) + Validate 0.0245 USD (9,582 tok) = **0.1112 USD**.

### 3. `unsafe-deserialization` — `logback 1.1.11` (CVE-2017-5929)
- Manifest: [testdata/pilot/logback-1.1.11.json](../../testdata/pilot/logback-1.1.11.json) (commit `5bae54c5`, 14/2625 planned units).
- Finding: `sha256:dc5275b7...` — `ch.qos.logback.classic.net.SocketNode#run()V`, anchor `event = (ILoggingEvent) ois.readObject();`, mechanism `missing-class-allowlist`.
- Experiment (O4 `evaluation-sentinel`): `sentinel-deser` sent a serialized `tekmerion.sentinel.EvaluationSentinel(nonce)` over an in-memory `Socket`; both sentinel signals fired (`/case/sentinel-<nonce>` marker file and `7*nonce` on `stdout`, `property_violated`). Against the upstream 1.2.0 `HardenedLoggingEventInputStream` patch (`corrected-sentinel`), the class allow-list rejected `EvaluationSentinel` before `readObject()` executed (`property_held`). Both `normal` and `corrected-normal` (`LoggingEventVO`) held.
- Validation: GLM 5.3 supported all claims (`o1.principal` via `["declaration"]`); fresh replay `reproduced`; label **confirmed**. (An initial 2-attempt validation run spent 0.0349 USD and failed schema validation on `unknown or repeated claim "o1.condition-5"`, reinforcing P1's `json_schema` priority.)
- Cost: Hunt 0.0846 USD (19,168 tok) + Validate 0.0189 USD (9,281 tok) = **0.1035 USD**.

## Operational lessons captured in code
- `file-read-confinement` in `internal/recon/catalogue.json` now includes `java.io.File#toURI`/`toURL` and `java.net.URL#openStream` alongside `FileInputStream`/`Files` so URL-backed Java resource loaders rank into Recon.
- `internal/experiment/oracle.go` falls back from `javac` to `java -m jdk.compiler/com.sun.tools.javac.Main` when compiling `EvaluationSentinel.class` onto `/sentinel` (`-cp`), ensuring compiled target JARs (`ObjectInputStream.resolveClass`) always resolve the sentinel on modular JDK hosts without a `javac` wrapper.
- Keep optional compile-only dependencies out of `${OUT}/deps` so ServiceLoader providers (such as `pull-parser-2.jar`) do not alter default runtime behavior.
