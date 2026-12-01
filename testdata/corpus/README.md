# Tekmerion evaluation corpus (OW-4)

A fixed set of labelled units the pipeline is measured against. Each change to a
selector, prompt or oracle reports its precision/recall delta here, so a claimed
improvement is backed by the label set rather than an opinion.

## One entry per file

`<id>.json`, schema `tekmerion-corpus-entry-1`, describing one investigated
`(target, revision, property, unit)` with a reviewer's ground truth. Shape and
validation live in `internal/corpus/corpus.go`:

- `verdict` — `true_positive` (a real, reachable defect of this property),
  `false_positive`, or `unknown` (excluded from precision/recall).
- `fp_category` — required for and only for a `false_positive`, from the closed
  set below.
- `provenance` — where the label came from (a confirmed pilot, a hand review, a
  harvested advisory), so a reader can audit it.

A label is a reviewer's judgment about a known case; it is never produced by the
tool. `id` is the stable join key corpus replay and `corpus-metrics -flagged`
match against.

## Closed false-positive categories

Mirrors Tekmerion's own rejection axes (and the OW-8 validate disqualifiers):

- `missing_sanitizer` — the path is guarded by a correct check the analysis did not model.
- `unreachable_from_api` — the sink is not reachable from the public API surface.
- `test_or_example` — the code is test, example or documentation code.
- `intended_api` — a documented, intentionally powerful API; the threat model does not grant the premise.
- `no_security_effect` — a real bug with no observable security effect for this property.
- `other`.

## Pivot gate

`corpus-metrics` reports each category's share of all false positives. A category
below 10% of FPs is not worth investing a feature line in — pivot to whichever
category actually dominates.

## Using it

```sh
go run ./cmd/tekmerion corpus-metrics
go run ./cmd/tekmerion corpus-metrics -flagged flagged-ids.json   # precision/recall
go run ./cmd/tekmerion corpus-metrics -format json
```

`-flagged` takes a JSON array of the entry ids the tool reported as candidates.

## Status

Seeded with the three confirmed held-out pilots (two `file-confinement`, one
`command-execution`). False-positive entries and negative-control fixtures per
property are added with each wave-1 property; automatic candidate-pair
harvesting from GHSA (`corpus-harvest`, network) remains to do.

## Adding an entry

1. Pick a stable `id` (`<target>_<revision>_<short-slug>`).
2. Write `<id>.json` with the identity, the `verdict`, and — for a false
   positive — one `fp_category`.
3. Record `provenance`; add `cve` when a public advisory applies.
4. `go run ./cmd/tekmerion corpus-metrics` must still load cleanly.
