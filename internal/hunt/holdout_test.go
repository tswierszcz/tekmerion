package hunt

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/state"
)

// TestHeldOutExemplarPrompt: the prompt of a held-out run omits the ablated
// exemplar, and its output validates only against that ablated rendering, so
// a held-out run can never be revalidated as if the exemplar had been shown.
func TestHeldOutExemplarPrompt(t *testing.T) {
	p, err := recon.SelectHeldOut("crypto-misuse", []string{"CVE-2019-3795"})
	if err != nil {
		t.Fatal(err)
	}
	prompt := promptFor(p)
	if strings.Contains(prompt, "CVE-2019-3795") || !strings.Contains(prompt, "CVE-2019-16303") {
		t.Fatal("held-out exemplar rendered, or the remaining one dropped")
	}
	ablated, err := recon.SelectHeldOut("file-confinement", []string{"CVE-2018-1002200"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(promptFor(ablated), "Illustrative chains") {
		t.Fatal("exemplar section rendered with every exemplar held out")
	}
	c := testContext()
	c.PromptSHA = hash([]byte(promptFor(ablated)))
	c.Identity = identity(c)
	o := resultFor(c)
	if err := o.validate(c, ablated); err != nil {
		t.Fatal(err)
	}
	if err := o.Validate(c); err == nil {
		t.Fatal("held-out context validated against the full prompt")
	}
}

// TestHuntHeldOutExemplar: Recon -hold-out-exemplar records the id in its
// manifest (never in the model context), plans the same units as a normal run,
// and the offline Hunt derived from it saves a prompt and task contexts
// without the exemplar, carries the id in its manifest and reports it.
func TestHuntHeldOutExemplar(t *testing.T) {
	ctx, work, parent, bin := preparedRecon(t)
	const cve = "CVE-2018-1002200"
	root := t.TempDir()
	q := func(dir string) *ariadne.CLI {
		return &ariadne.CLI{Binary: bin, Bundle: filepath.Join(work, "bundle"), Evidence: ariadne.Recorder{Root: filepath.Join(dir, "ariadne-invocations")}}
	}
	limits := recon.DefaultLimits()
	limits.MaxEntries = 64
	limits.MaxBytes = 128 << 10
	if err := recon.Start(ctx, recon.Options{Work: work, State: filepath.Join(root, "bad"), Limits: limits, Offline: true, Querier: q(filepath.Join(root, "bad")), HoldOutExemplars: []string{"CVE-2019-3795"}}); err == nil || !strings.Contains(err.Error(), "not an exemplar") {
		t.Fatalf("another property's exemplar accepted: %v", err)
	}
	held := filepath.Join(root, "recon-held")
	if err := recon.Start(ctx, recon.Options{Work: work, State: held, Limits: limits, Offline: true, Querier: q(held), HoldOutExemplars: []string{cve}}); err != nil {
		t.Fatal(err)
	}
	if err := recon.Resume(ctx, held, nil); err != nil {
		t.Fatal(err)
	}
	rs, rsnap := openRecon(t, ctx, held)
	var rm recon.Manifest
	if err := decode(ctx, rs, rsnap.Run.ManifestSHA, &rm); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rm.HeldOutExemplars, []string{cve}) {
		t.Fatalf("Recon provenance lacks the held-out id: %v", rm.HeldOutExemplars)
	}
	rawContext, err := rs.Get(ctx, rm.ContextSHA)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawContext), cve) {
		t.Fatal("held-out id leaked into the Recon model context")
	}
	report, err := recon.Architecture(ctx, rs, rsnap)
	if err != nil || !strings.Contains(report, "Held-out by exemplar ablation") || !strings.Contains(report, cve) {
		t.Fatalf("Recon report does not surface the hold-out: %v", err)
	}
	_, normal := openRecon(t, ctx, parent)
	var a, b []string
	for _, u := range normal.Coverage {
		a = append(a, u.ID)
	}
	for _, u := range rsnap.Coverage {
		b = append(b, u.ID)
	}
	slices.Sort(a)
	slices.Sort(b)
	if len(a) == 0 || !slices.Equal(a, b) {
		t.Fatal("hold-out changed planned unit identities")
	}

	dir := filepath.Join(root, "hunt")
	if err := Start(ctx, Options{Recon: held, Work: work, State: dir, Binary: bin, MaxUnits: 2, Offline: true}); err != nil {
		t.Fatal(err)
	}
	if err := Resume(ctx, dir, nil, nil); err != nil {
		t.Fatal(err)
	}
	s, snap, m := openRun(t, ctx, dir)
	if !slices.Equal(m.HeldOutExemplars, []string{cve}) {
		t.Fatalf("Hunt provenance lacks the held-out id: %v", m.HeldOutExemplars)
	}
	full, _ := recon.SelectProperty(m.Property)
	if m.PromptSHA == hash([]byte(promptFor(full))) {
		t.Fatal("Hunt recorded the full-catalogue prompt")
	}
	prompt, err := s.Get(ctx, m.PromptSHA)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(prompt), cve) || strings.Contains(string(prompt), "Illustrative chains") {
		t.Fatal("held-out exemplar in the saved Hunt prompt")
	}
	if len(m.Jobs) == 0 {
		t.Fatal("held-out Hunt planned no tasks")
	}
	for _, j := range m.Jobs {
		raw, err := s.Get(ctx, j.ContextSHA)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), cve) {
			t.Fatalf("held-out id in Hunt task context %s", j.TaskID)
		}
	}
	out, err := Report(ctx, s, snap)
	if err != nil || !strings.Contains(out, "Held-out by exemplar ablation") {
		t.Fatalf("Hunt report does not surface the hold-out: %v", err)
	}
}

func openRecon(t *testing.T, ctx context.Context, dir string) (*state.Store, *state.Snapshot) {
	t.Helper()
	s, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s, snap
}

// TestReconPropertyOverride: recon -property scans one prepared build for
// another catalogue property; the choice is recorded in the Recon manifest
// and report, and the Hunt derived from it runs for that property.
func TestReconPropertyOverride(t *testing.T) {
	ctx, work, _, bin := preparedRecon(t)
	root := t.TempDir()
	q := func(dir string) *ariadne.CLI {
		return &ariadne.CLI{Binary: bin, Bundle: filepath.Join(work, "bundle"), Evidence: ariadne.Recorder{Root: filepath.Join(dir, "ariadne-invocations")}}
	}
	limits := recon.DefaultLimits()
	limits.MaxEntries = 64
	limits.MaxBytes = 128 << 10
	if err := recon.Start(ctx, recon.Options{Work: work, State: filepath.Join(root, "bad"), Limits: limits, Offline: true, Querier: q(filepath.Join(root, "bad")), Property: "no-such-property"}); err == nil {
		t.Fatal("unknown -property accepted")
	}
	dir := filepath.Join(root, "recon-cmd")
	if err := recon.Start(ctx, recon.Options{Work: work, State: dir, Limits: limits, Offline: true, Querier: q(dir), Property: "command-execution"}); err != nil {
		t.Fatal(err)
	}
	if err := recon.Resume(ctx, dir, nil); err != nil {
		t.Fatal(err)
	}
	rs, rsnap := openRecon(t, ctx, dir)
	var rm recon.Manifest
	if err := decode(ctx, rs, rsnap.Run.ManifestSHA, &rm); err != nil {
		t.Fatal(err)
	}
	if rm.PropertyOverride != "command-execution" || rm.DeclaredProperty == "command-execution" {
		t.Fatalf("override not recorded: %+v", rm)
	}
	report, err := recon.Architecture(ctx, rs, rsnap)
	if err != nil || !strings.Contains(report, "Property chosen by -property: command-execution") {
		t.Fatalf("Recon report does not surface the override: %v", err)
	}
	h := filepath.Join(root, "hunt")
	if err := Start(ctx, Options{Recon: dir, Work: work, State: h, Binary: bin, MaxUnits: 2, Offline: true}); err != nil {
		t.Fatal(err)
	}
	_, _, m := openRun(t, ctx, h)
	if m.Property != "command-execution" {
		t.Fatalf("Hunt property %q, want command-execution", m.Property)
	}
}
