# Wave 2 OWASP pilot metrics — `outbound-request`, `resource-exhaustion`, `expression-injection`

Date: 2026-12-05. All three Wave 2 property families from [OWASP_COVERAGE_PLAN.md](../OWASP_COVERAGE_PLAN.md) were confirmed end-to-end on real held-out pre-fix JVM libraries, with the official upstream fix patch as the corrected control and `export -verify` passing on each export.

Chain used for every pilot: `prepare` (real Ariadne) → `recon -offline` → targeted `hunt` (`hunt-14`) → sandboxed `experiment` (`bwrap` + `prlimit` + `systemd-run`, host-evaluated O3/O4/O7 oracles) → independent `validate` (`tekmerion-decision-rules-5`, fresh-worker replay) → `export -provenance real` + `export -verify`.

## Summary

| Property | OWASP / CWE | Oracle | Target (pre-fix → fix) | Advisory | Hunt model | Validate model | Exported spend (USD) | Decision |
|---|---|---|---|---|---|---|---|---|
| `outbound-request` | A01 / 918, 441 | O3 (`loopback-listener`) | `org.apache.commons:commons-text:1.9` → `1.10.0` (`b9b40b90`) | CVE-2022-42889 | Claude Sonnet 5.5 | GLM 5.3 | 0.2594 (3 req) | **confirmed** |
| `resource-exhaustion` | A10 / 400, 1333, 674, 770 | O7 (`bounded-measurement`) | `org.yaml:snakeyaml:1.30` → `1.31` (`fc300780`) | CVE-2022-25857 | Claude Sonnet 5.5 | Gemini 3.8 Flash | 0.1769 (2 req) | **confirmed** |
| `expression-injection` | A05 / 917, 94, 1336 | O4 (`evaluation-sentinel`) | `spring-cloud-function-context:3.2.2` → `3.2.3` (`dc5128b8`) | CVE-2022-22963 | GPT-5.6 Luna | Gemini 3.8 Flash | 0.0400 (3 req) | **confirmed** |

Total exported chain spend across the three Wave 2 families: **0.4763 USD** (8 paid model calls; 0 outstanding). All three harnesses were checked-in Java (`CommonsTextSSRFHarness.java`, `SnakeYamlDoSHarness.java`, `RoutingFunctionHarness.java`), not generated from the candidate.

## Pilot details

### 1. `outbound-request` — `commons-text 1.9` (CVE-2022-42889, "Text4Shell")
- Manifest: [testdata/pilot/commons-text-1.9.json](../../testdata/pilot/commons-text-1.9.json) (commit `cb85bed4`). Coverage: 855 units (1 candidate, 16 blocked, 838 deferred).
- Finding `sha256:fe060638...` — entry `org.apache.commons.text.StringSubstitutor#replace(Ljava/lang/String;)Ljava/lang/String;`, root cause `lookup/UrlStringLookup.java:75-79`, anchor `new URL(urlStr)`, mechanism `missing-host-allowlist`.
- Experiment (O3 `loopback-listener`): `ssrf-loopback` (`${url:UTF-8:http://127.0.0.1:PORT/...}` through `StringSubstitutor.createInterpolator()`) delivered a `GET` carrying the per-case token to the in-netns listener (`property_violated`). `normal`, `corrected-ssrf` and `corrected-normal` (1.10.0 patch removing DNS/URL/SCRIPT from the default lookups) held.
- Validation: all claims supported; fresh replay `reproduced`; label **confirmed**.
- Cost: Hunt 0.2309 USD (2 req, 54,507 tok) + Validate 0.0286 USD (11,279 tok) = **0.2594 USD**.

### 2. `resource-exhaustion` — `snakeyaml 1.30` (CVE-2022-25857)
- Manifest: [testdata/pilot/snakeyaml-1.30.json](../../testdata/pilot/snakeyaml-1.30.json) (commit `49227c24`, offline build). Coverage: 771 units (1 candidate, 23 blocked, 747 deferred).
- Finding `sha256:01c6b50c...` — entry `org.yaml.snakeyaml.composer.Composer#getNode()Lorg/yaml/snakeyaml/nodes/Node;`, root cause `composer/Composer.java:185-188`, anchor `node = composeSequenceNode(anchor);`, mechanism `unbounded-recursion`.
- Experiment (O7 `bounded-measurement`, `scaling: {metric: wall_ms, max_exponent: 1.5, min_measure: 500}`): candidate scales 60/120/240 each complete (`property_held` per case), but the host-evaluated cross-case verdict is a violation — `wall_ms` grew super-linearly (exponent 1.83, final step 2.87 > bound 1.50; peak 9813 ms ≥ floor 500). `deep-sequence-overflow` ended in `StackOverflowError`. Against the 1.31 `nestingDepthLimit` patch every corrected case failed fast with a controlled exception (`target_exception`, held) and `corrected-normal` held.
- Validation: all claims supported; fresh replay `reproduced`; label **confirmed**. This needed the O7 exemption in `decide` contradictions: per-case `held` on scaled candidate runs is expected under O7 and must not count as "cites a held candidate case" when the cross-case scaling verdict reproduced. The validate prompt also explains the O7 evidence shape (now `validate-8`; see below).
- Cost: Hunt 0.1440 USD (39,029 tok) + Validate 0.0329 USD (17,675 tok) = **0.1769 USD**.

### 3. `expression-injection` — `spring-cloud-function 3.2.2` (CVE-2022-22963)
- Manifest: [testdata/pilot/spring-cloud-function-3.2.2.json](../../testdata/pilot/spring-cloud-function-3.2.2.json) (commit `8d623af0`). Coverage: 396 units (1 candidate, 54 blocked, 341 deferred). Static axis for the entry is `incomplete` (Spring call graph).
- Finding `sha256:ec96d0f9...` — entry `org.springframework.cloud.function.context.config.RoutingFunction#apply(Ljava/lang/Object;)Ljava/lang/Object;`, root cause `RoutingFunction.java:196-209`, anchor `Expression expression = spelParser.parseExpression(routingExpression);`, mechanism `unrestricted-eval-context`.
- Experiment (O4 `evaluation-sentinel`): `spel-sentinel` sent a `spring.cloud.function.routing-expression` header with a `T(...)` reference to `EvaluationSentinel`; both sentinel signals fired (`property_violated`). Against the 3.2.3 `SimpleEvaluationContext` patch, `corrected-spel` was rejected with a controlled exception (`target_exception`, held); `normal` and `corrected-normal` held.
- Validation: all claims supported; fresh replay `reproduced`; label **confirmed**.
- Cost: Hunt 0.0130 USD (2 req, 39,333 tok) + Validate 0.0271 USD (18,280 tok) = **0.0400 USD**.

## Operational lessons captured in code
- **Large Spring call graphs:** Ariadne bundle verification now streams and hash-checks datasets and keeps byte-offset pointers instead of a `map[string]any` of every record; edge/call records are checked in a second, typed pass. Recon root-path targets prefer application (source-backed) nodes. Sanitizer-cut graph loading uses the same streaming path.
- **Structured outputs:** Hunt and Validate `json_schema` pin `input_identity` (and Hunt `entry_id`) as single-value enums; an empty `{}` harness emitted by a structured-output provider normalizes to "no harness" instead of failing validation.
- **O7 in validation:** the validate context carries `oracle`, the cross-case `scaling` verdict and per-case `metrics`; `decide` does not treat held per-case O7 candidates as a contradiction when reproduction is `reproduced`.
- **Prompt revision:** the validate prompt text gained the O7 sentence during these pilots. The constant is now `validate-8`; the snakeyaml and spring-cloud-function validation states were produced with that text while it was still labelled `validate-7` (their recorded prompt hash is authoritative). `instructions.json` is synced to `validate-8` / `tekmerion-decision-rules-5`.
- **Corpus:** each pilot adds a true positive and a corrected-control false positive (`missing_sanitizer`) under `testdata/corpus/`.

Pilot states, specs, harnesses, patches and exports are kept outside the repository in `/opt/src/tekmerion-pilot/wave2/`.
