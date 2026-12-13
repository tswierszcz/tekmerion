package export

import (
	"fmt"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/recon"
)

// classification renders a finding's CWE/OWASP labels as one prose fragment, or
// "" when the property carries none. The OWASP id is expanded to id and title
// from the pinned map; an unknown id degrades to the bare id.
func classification(cwe []string, owasp string) string {
	parts := []string{}
	for _, c := range cwe {
		parts = append(parts, "CWE-"+cell(c))
	}
	if owasp != "" {
		if title, ok := recon.OWASPTitle(owasp); ok {
			parts = append(parts, cell(owasp)+" "+cell(title))
		} else {
			parts = append(parts, cell(owasp))
		}
	}
	return strings.Join(parts, ", ")
}

func cell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ", "`", "'").Replace(s)
}

// sentence ends a saved reason with a period so it reads as prose.
func sentence(s string) string {
	s = cell(strings.TrimSpace(s))
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func linkTo(text, rel string) string {
	if rel == "" {
		return cell(text)
	}
	return "[" + cell(text) + "](" + rel + ")"
}

// Markdown renders report.md from the same Report as report.json, so the two
// cannot disagree. It adds no facts of its own.
func Markdown(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Tekmerion research report\n\nSchema `%s`; generated %s; provenance **%s**.\n\n", r.Schema, r.GeneratedAt, r.Provenance)
	t := r.Target
	fmt.Fprintf(&b, "Target: %s at `%s`. Source tree `%s`; app `%s`; analysis `%s`; prepared manifest `%s`.\n\n", cell(t.Repository), t.Revision, t.SourceTree, t.App, t.AnalysisID, t.PreparedSHA)

	s := r.Summary
	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "Candidates: **%d** — confirmed **%d**, needs validation **%d**, rejected **%d**. Without an experiment: %d; without independent validation: %d.\n\n", s.Candidates, s.Labels["confirmed"], s.Labels["needs_validation"], s.Labels["rejected"], s.Unexperimented, s.Unvalidated)
	if s.Defects != s.Candidates {
		fmt.Fprintf(&b, "Distinct defects: **%d**; the other %d candidates are call sites of one of them (same defect class, reached by calls from the anchor; a textual heuristic that groups findings without merging their evidence).\n\n", s.Defects, s.Candidates-s.Defects)
	}
	fmt.Fprintf(&b, "Coverage units: %d (%s).\n\n", s.CoverageUnits, counts(s.Coverage))
	fmt.Fprintf(&b, "LLM spend: **%s USD** settled, %s USD outstanding, %d requests. Completion: %s.\n\n", r.Costs.Settled, r.Costs.Outstanding, r.Costs.Requests, cell(s.Completion))

	for _, f := range r.Findings {
		fmt.Fprintf(&b, "## Finding %s — %s\n\n", short(f.ID), f.Label)
		fmt.Fprintf(&b, "Candidate `%s`; origin %s; property %s.\n\n", f.ID, f.Origin, f.Property)
		if f.CallSiteOf != "" {
			fmt.Fprintf(&b, "Call site of finding %s: its anchor reaches that finding's target method through calls, so it reports the same defect where it is invoked.\n\n", short(f.CallSiteOf))
		}
		if cls := classification(f.CWE, f.OWASP); cls != "" {
			fmt.Fprintf(&b, "Classification: %s.\n\n", cls)
		}
		fmt.Fprintf(&b, "Decision: **%s**. %s\n\n", f.Label, sentence(f.Reason))
		fmt.Fprintf(&b, "Axes: defect **%s**; reproduction **%s**; fresh replay **%s**; novelty **%s**. Static: %s.\n\n", f.Defect, f.Reproduction, f.Replay, f.Novelty, cell(f.Static))
		fmt.Fprintf(&b, "Root cause: `%s`, anchor `%s`. Mechanism: %s. Invariant: %s. Prediction: %s.\n\n", cell(f.RootCause), cell(f.Anchor), cell(f.Mechanism), cell(f.Invariant), cell(f.Prediction))
		b.WriteString("| Prerequisite | Claim | Verifier |\n|---|---|---|\n")
		for _, c := range f.Claims {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", c.ID, cell(c.Text), c.Verifier)
		}
		b.WriteString("\n| API entry | Unit | Static | Resolution / search / model | Evidence |\n|---|---|---|---|---|\n")
		for _, o := range f.Occurrences {
			fmt.Fprintf(&b, "| %s | %s | %s | %s / %s / %s | %s |\n", cell(o.Entry), short(o.Unit), o.Static, o.Resolution, o.Search, o.Model, linkTo("occurrence", o.Evidence))
		}
		for _, e := range f.Experiments {
			fmt.Fprintf(&b, "\n### Reproduction (experiment %s): %s\n\n%s Reproducer: [%s](%s/README.md).\n\n| Case | Role | Variant | Outcome | Assertion | Outside confinement | Evidence |\n|---|---|---|---|---|---|---|\n", e.ExperimentRun, e.Outcome, sentence(e.Reason), e.Reproducer, e.Reproducer)
			for _, c := range e.Cases {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", c.ID, c.Role, c.Variant, c.Outcome, c.Assertion, cell(strings.Join(c.Escapes, ", ")), linkTo("observation", c.Evidence))
			}
			if in := e.Intake; in != nil {
				fmt.Fprintf(&b, "\nFed from CVE intake %s (package `%s`); Hunt selection **%s**.", cell(in.CVE), in.PackageSHA, in.HuntSelection)
				if in.ReproducerSHA != "" {
					fmt.Fprintf(&b, " Harness: the supplied reproducer `%s`, run unchanged.", in.ReproducerSHA)
				}
				if in.PatchSHA != "" {
					fmt.Fprintf(&b, " Corrected variant: the intake's patch `%s`.", in.PatchSHA)
				}
				b.WriteString("\n")
			}
		}
		for _, v := range f.Reviews {
			fmt.Fprintf(&b, "\n### Review (validation %s, %s)\n\nVerifier **%s**; fresh replay **%s**; label **%s** (rules `%s`). %s %s\n\n", v.ValidationRun, v.Mode, v.Verifier, v.Replay, v.Label, v.Rules, sentence(v.Reason), linkTo("decision", v.Evidence))
			for _, c := range v.Controls {
				fmt.Fprintf(&b, "- Control: %s\n", cell(c))
			}
			for _, x := range v.Disqualifiers {
				fmt.Fprintf(&b, "- Disqualifier: %s\n", cell(x))
			}
			for _, x := range v.Contradictions {
				fmt.Fprintf(&b, "- Contradiction between axes: %s\n", cell(x))
			}
		}
		if len(f.Unresolved) > 0 {
			b.WriteString("\nUnresolved facts:\n\n")
			for _, u := range f.Unresolved {
				fmt.Fprintf(&b, "- %s\n", cell(u))
			}
		}
		b.WriteString("\n")
	}
	if len(r.Findings) == 0 {
		b.WriteString("## Findings\n\nNo candidate was generated in the investigated scope.\n\n")
	}

	b.WriteString("## Coverage\n\n| Unit | Initial | Current | Reason |\n|---|---|---|---|\n")
	for _, u := range r.Coverage {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", short(u.ID), u.Initial, u.Current, cell(u.Reason))
	}
	b.WriteString("\n## Costs\n\n| Run | Kind | Limit USD | Settled USD | Outstanding USD | Requests | Tokens |\n|---|---|---|---|---|---|---|\n")
	for _, c := range r.Costs.Runs {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %d |\n", c.RunID, c.Kind, c.Limit, c.Settled, c.Outstanding, c.Requests, c.Tokens)
	}
	fmt.Fprintf(&b, "\n%s\n\n## Runs\n\n| Kind | Run | Status | Mode | Snapshot | Source |\n|---|---|---|---|---|---|\n", cell(r.Costs.Note))
	for _, run := range r.Runs {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` | %s |\n", run.Kind, run.RunID, run.Status, run.Mode, run.SnapshotSHA, cell(run.Source))
	}
	if sr := r.SAST; sr != nil {
		fmt.Fprintf(&b, "\n## SAST provenance\n\nSARIF `%s`; %d findings, %d mapped to this property; %d unit(s) selected. SAST supplies discovery leads only — a selected unit is still investigated by Hunt, experiment and independent validation.\n\n", sr.SARIFSHA, sr.Findings, sr.PropertyFindings, len(sr.Selected))
		if len(sr.UnmappedRules) > 0 {
			fmt.Fprintf(&b, "Unmapped rules (no catalogue property): %s.\n\n", cell(strings.Join(sr.UnmappedRules, ", ")))
		}
		if len(sr.Dormant) > 0 {
			b.WriteString("Dormant sinks — mapped but not reachable from the public API in the Recon graph (a reported boundary, not evidence of safety; reopened when the graph changes):\n\n| Status | Rule | Path | Line |\n|---|---|---|---|\n")
			for _, d := range sr.Dormant {
				fmt.Fprintf(&b, "| %s | %s | %s | %d |\n", d.Status, cell(d.RuleID), cell(d.Path), d.Line)
			}
			b.WriteString("\n")
		}
		if sr.PriorRunID != "" {
			fmt.Fprintf(&b, "Reopen check against Hunt run %s (%d dormant sink(s) there): %d reopened — reached by this Recon graph and planned in this wave.\n\n", sr.PriorRunID, sr.PriorDormant, len(sr.Reopened))
			if len(sr.Reopened) > 0 {
				b.WriteString("| Status | Rule | Path | Line | Units |\n|---|---|---|---|---|\n")
				for _, u := range sr.Reopened {
					fmt.Fprintf(&b, "| %s | %s | %s | %d | %s |\n", u.Status, cell(u.RuleID), cell(u.Path), u.Line, cell(strings.Join(u.Units, ", ")))
				}
				b.WriteString("\n")
			}
		}
	}
	if in := r.Intake; in != nil {
		writeIntake(&b, in)
	}
	if len(r.HeldOutExemplars) > 0 {
		fmt.Fprintf(&b, "\n## Held-out exemplars\n\nThis run was held-out by exemplar ablation: catalogue exemplar(s) %s of the property were removed from the Hunt prompt, so the model was not shown their chains.\n\n", cell(strings.Join(r.HeldOutExemplars, ", ")))
	}
	if len(r.Leads) > 0 {
		b.WriteString("\n## Negative-space leads\n\nRecon answers to catalogue questions about controls that should exist on the path but may be absent (A06). Leads are not findings and are not counted as coverage: **dormant** — the cited place appears to lack the control; **dark** — the supplied context cannot show it.\n\n| Status | Entry | Question | Observation | Citations |\n|---|---|---|---|---|\n")
		for _, l := range r.Leads {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", l.Status, cell(l.EntryID), cell(l.Question), cell(l.Observation), cell(strings.Join(l.Citations, ", ")))
		}
		b.WriteString("\n")
	}
	if d := r.Dark; d != nil {
		fmt.Fprintf(&b, "\n## Dark coverage\n\nProperty `%s` is **dark**: %s. This is a limit of the tooling, not evidence of safety.\n\n", d.Property, cell(d.Reason))
	}
	b.WriteString("\n## Gaps\n\n")
	for _, g := range r.Gaps {
		fmt.Fprintf(&b, "- %s\n", cell(g))
	}
	b.WriteString("\n## Limits\n\n")
	for _, l := range r.Limits {
		fmt.Fprintf(&b, "- %s\n", cell(l))
	}
	b.WriteString("\nEvidence: [index](evidence/index.json). Every artifact is stored under its SHA-256 and was verified before this export was marked complete.\n")
	return b.String()
}

func short(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func counts(m map[string]int) string {
	order := []string{"planned", "checked", "candidate", "blocked", "deferred", "out_of_scope"}
	parts := []string{}
	for _, k := range order {
		if m[k] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
		}
	}
	return strings.Join(parts, ", ")
}

// writeIntake renders the Hunt run's CVE intake provenance.
func writeIntake(b *strings.Builder, in *hunt.IntakeProvenance) {
	fmt.Fprintf(b, "\n## CVE intake\n\n%s, goal %s, **%s** stage. Package `%s`; binary-to-source correspondence %s (%s). %d unit(s) selected.", cell(in.CVE), in.Goal, in.Stage, in.PackageSHA, in.Correspondence, in.CorrespondenceScope, len(in.Selected))
	switch {
	case in.Variants != nil:
		v := in.Variants
		c := v.Confirmation
		fmt.Fprintf(b, " Gated on validation %s, which labelled candidate `%s` **%s** (experiment %s, Hunt selection %s). Variant leads: SARIF `%s`, %d finding(s), rules %s; %d unit(s) planned, %d excluded as the confirmed candidate's own, %d lead(s) on no unit.\n", c.ValidationRunID, short(c.CandidateID), c.Label, c.ExperimentRunID, c.HuntSelection, v.SARIFSHA, v.Findings, cell(strings.Join(v.RuleIDs, ", ")), len(v.Selected), len(v.ExcludedConfirmed), len(v.Unreached))
	case in.Advisory != nil:
		a := in.Advisory
		if a.Fallback {
			fmt.Fprintf(b, " Advisory-guided (%s, no patch): the advisory names no planned unit's code, so all %d planned unit(s) were selected.", a.Basis, len(in.Selected))
		} else {
			fmt.Fprintf(b, " Advisory-guided (%s, no patch): %d unit(s) whose entry or witness code the advisory names.", a.Basis, len(a.Matches))
		}
		b.WriteString(" The advisory steers selection and is shown to Hunt as untrusted context; it is never evidence.\n")
	default:
		fmt.Fprintf(b, " Patch-guided: %d unit(s) contain a patched line.", len(in.Direct))
		if ct := in.CallerTier; ct != nil {
			if ct.SelectedHops > 0 {
				fmt.Fprintf(b, " Caller tier (%s): %d unit(s) cross a class %d class hop(s) up the call graph from a patched method.", ct.Basis, len(ct.Selected), ct.SelectedHops)
			} else {
				fmt.Fprintf(b, " Caller tier (%s) selected no unit within %d class hops.", ct.Basis, ct.MaxHops)
			}
		}
		b.WriteString(" The patch only steers selection; it is never shown to the model.")
		if len(in.AdvisoryShown) > 0 {
			b.WriteString(" The advisory text is shown to Hunt as untrusted context.")
		}
		b.WriteString("\n")
	}
	if len(in.Gaps) > 0 {
		b.WriteString("\n")
		for _, g := range in.Gaps {
			fmt.Fprintf(b, "- %s\n", cell(g))
		}
	}
}
