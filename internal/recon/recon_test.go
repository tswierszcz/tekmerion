package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/llm/envelope"
	"github.com/tswierszcz/tekmerion/internal/manifest"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/pricing"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

type discovery struct {
	entries  []sourceindex.Entry
	calls    int
	bad      bool
	paginate bool
	// effect maps an entry index to the node count of its path to a
	// property-effect call; the fixture graph reaches no effect otherwise.
	effect map[int]int
	// source is the same for a declared lower-trust source call.
	source map[int]int
	// scope is the project's research_scope.
	scope json.RawMessage
}

func (d *discovery) Query(_ context.Context, raw []byte) (*ariadne.Result, error) {
	d.calls++
	var request struct {
		Operation string `json:"operation"`
		Filters   struct {
			Nodes       []string `json:"node_ids"`
			Prefix      string   `json:"declared_class_prefix"`
			ClassPrefix string   `json:"class_prefix"`
		} `json:"filters"`
		Targets []struct {
			ID       string `json:"id"`
			MethodID string `json:"method_id"`
		} `json:"targets"`
		NodeID string  `json:"node_id"`
		Cursor *string `json:"cursor"`
	}
	if err := jsonx.Decode(raw, &request, true); err != nil {
		return nil, err
	}
	records := []any{}
	switch request.Operation {
	case "entries":
		for i := range d.entries {
			records = append(records, map[string]any{"record_type": "root", "node_id": fmt.Sprintf("node-%d", i)})
		}
	case "methods":
		if request.Filters.ClassPrefix == "ex.pkg.Helper" {
			// Constructors of the callee helpers' class: one configuring
			// constructor and a two-line delegating one (trivial).
			line := func(a, b int) map[string]any {
				return map[string]any{"binding": "declared", "line_start": a, "line_end": b}
			}
			records = append(records,
				map[string]any{"node_id": "ctor-config", "node_kind": "method", "method": map[string]any{"class": "ex.pkg.Helper", "name": "<init>", "descriptor": "(Z)V"}, "source": line(10, 20)},
				map[string]any{"node_id": "ctor-delegate", "node_kind": "method", "method": map[string]any{"class": "ex.pkg.Helper", "name": "<init>", "descriptor": "()V"}, "source": line(30, 31)},
				map[string]any{"node_id": "ctor-other", "node_kind": "method", "method": map[string]any{"class": "ex.pkg.HelperOther", "name": "<init>", "descriptor": "()V"}, "source": line(40, 50)})
			break
		}
		if len(request.Filters.Nodes) > 0 && (strings.HasPrefix(request.Filters.Nodes[0], "sink-") || strings.HasPrefix(request.Filters.Nodes[0], "src-")) {
			for _, id := range request.Filters.Nodes {
				records = append(records, map[string]any{"node_id": id, "node_kind": "method", "method": map[string]any{"method_id": "m-" + id}})
			}
			break
		}
		witness := len(request.Filters.Nodes) != len(d.entries)
		for _, id := range request.Filters.Nodes {
			if !strings.HasPrefix(id, "node-") {
				witness = true
			}
		}
		if witness {
			// Witness path resolution; source callers stay unresolved.
			for _, id := range request.Filters.Nodes {
				var i int
				if _, err := fmt.Sscanf(id, "node-%d", &i); err == nil {
					e := d.entries[i]
					records = append(records, map[string]any{"node_id": id, "node_kind": "method", "method": map[string]any{"class": e.Class, "name": e.Name, "descriptor": e.Descriptor, "class_sha256": e.ClassSHA256, "instance_id": "app"}})
				} else if !strings.HasPrefix(id, "src-") {
					records = append(records, map[string]any{"node_id": id, "node_kind": "method", "method": map[string]any{"class": "ex.pkg.Helper", "name": strings.ReplaceAll(id, "-", "_"), "descriptor": "()V", "class_sha256": "sha", "instance_id": "app"}})
				}
			}
			break
		}
		for i, e := range d.entries {
			records = append(records, map[string]any{"node_id": fmt.Sprintf("node-%d", i), "node_kind": "method", "method": map[string]any{"class": e.Class, "name": e.Name, "descriptor": e.Descriptor, "class_sha256": e.ClassSHA256, "instance_id": "app"}})
		}
	case "calls":
		prefix := request.Filters.Prefix
		if prefix == "" {
			break
		}
		// A read does not rank; only the effect call does.
		if strings.HasPrefix("java.io.File", prefix) {
			records = append(records, map[string]any{"declared_class": "java.io.File", "declared_name": "exists", "site": map[string]any{"caller_node_id": "reader"}})
		}
		if strings.HasPrefix("java.io.FileOutputStream", prefix) {
			for i := range d.effect {
				records = append(records, map[string]any{"declared_class": "java.io.FileOutputStream", "declared_name": "<init>", "site": map[string]any{"caller_node_id": fmt.Sprintf("sink-%d", i)}})
			}
		}
		if strings.HasPrefix("java.util.zip.ZipEntry", prefix) {
			records = append(records, map[string]any{"declared_class": "java.util.zip.ZipEntry", "declared_name": "getSize", "site": map[string]any{"caller_node_id": "sizer"}})
			for i := range d.source {
				records = append(records, map[string]any{"declared_class": "java.util.zip.ZipEntry", "declared_name": "getName", "site": map[string]any{"caller_node_id": fmt.Sprintf("src-%d", i)}})
			}
		}
	case "callees":
		// One hop: an entry node (node-N) calls two cross-class helpers; the
		// helpers themselves call nothing, so the BFS closure is bounded.
		if strings.HasPrefix(request.NodeID, "node-") {
			records = append(records,
				map[string]any{"record_type": "edge", "from": request.NodeID, "to": "callee-shell"},
				map[string]any{"record_type": "edge", "from": request.NodeID, "to": "callee-quote"})
		}
	case "reachability":
		results := []any{}
		for _, target := range request.Targets {
			var i int
			distance := d.effect
			if _, err := fmt.Sscanf(target.ID, "sink-%d", &i); err != nil {
				if _, err := fmt.Sscanf(target.ID, "src-%d", &i); err != nil {
					return nil, errors.New("reachability target is not a resolved caller")
				}
				distance = d.source
			}
			if target.MethodID != "m-"+target.ID {
				return nil, errors.New("reachability target is not a resolved caller")
			}
			// root, intermediate methods, then the calling target.
			path := []string{fmt.Sprintf("node-%d", i)}
			for k := 1; k < distance[i]-1; k++ {
				path = append(path, fmt.Sprintf("mid-%d-%d", i, k))
			}
			if distance[i] > 1 {
				path = append(path, target.ID)
			}
			results = append(results, map[string]any{"target_id": target.ID, "search": map[string]any{"state": "found"}, "entries": []any{map[string]any{"root_node_id": fmt.Sprintf("node-%d", i), "path": map[string]any{"node_ids": path}}}})
		}
		response, _ := json.Marshal(map[string]any{"results": results})
		return &ariadne.Result{RawRequest: raw, RawResponse: response, Outcome: ariadne.OutcomeResult, ValidationScope: "bundle", Provenance: ariadne.ProvenanceFixture}, nil
	}
	var cursor any
	truncated := false
	if d.paginate {
		cursor = "repeat-cursor"
		truncated = true
	}
	response, _ := json.Marshal(map[string]any{"records": records, "page": map[string]any{"next_cursor": cursor, "truncated": truncated, "work_complete": true}})
	result := &ariadne.Result{RawRequest: raw, RawResponse: response, Outcome: ariadne.OutcomeResult, ValidationScope: "bundle", Provenance: ariadne.ProvenanceFixture}
	if d.bad {
		result.Outcome = ariadne.OutcomeUnusable
		return result, errors.New("fixture invalid graph proof")
	}
	return result, nil
}
func fixture(t *testing.T) (string, *discovery) {
	t.Helper()
	return fixtureScope(t, nil)
}
func fixtureScope(t *testing.T, scope json.RawMessage) (string, *discovery) {
	t.Helper()
	work := t.TempDir()
	if err := os.CopyFS(filepath.Join(work, "src/src"), os.DirFS("../../testdata/sourceindex/src")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(work, "out"), 0700); err != nil {
		t.Fatal(err)
	}
	jar, err := os.ReadFile("../../testdata/sourceindex/sample.jar")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "out/sample.jar"), jar, 0600); err != nil {
		t.Fatal(err)
	}
	project := manifest.Project{SchemaVersion: manifest.ProjectSchema, Target: manifest.Target{Repository: "https://example.invalid/fixture", Revision: strings.Repeat("a", 40), SourceRoots: []sourceindex.Root{{Path: "src", Artifact: "sample.jar"}}}, Build: manifest.Recipe{Network: manifest.NetworkNone, Steps: []manifest.Step{{Name: "fixture", Argv: []string{"true"}}}, Outputs: manifest.Outputs{App: "sample.jar"}}, Scenario: manifest.Scenario{Roots: "api"}, ResearchScope: scope}
	projectRaw, _ := json.Marshal(project)
	ix, err := sourceindex.Build(filepath.Join(work, "src"), filepath.Join(work, "out"), project.Target.SourceRoots)
	if err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(work, "source-index.json")
	if err := ix.Save(indexPath); err != nil {
		t.Fatal(err)
	}
	indexRaw, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(work, "src/src/ex/pkg/Sample.java"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(work, "bundle"), 0700); err != nil {
		t.Fatal(err)
	}
	identity, meta := []byte(`{"fixture":"identity"}`), []byte(`{"fixture":"manifest"}`)
	for name, raw := range map[string][]byte{"identity.json": identity, "manifest.json": meta} {
		if err := os.WriteFile(filepath.Join(work, "bundle", name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := manifest.Run{SchemaVersion: manifest.RunSchema, Project: projectRaw, ProjectOriginal: projectRaw, ProjectSHA256: hash(projectRaw), Source: manifest.Source{Repository: project.Target.Repository, Commit: project.Target.Revision, Files: 1, TreeSHA256: hash([]byte(hash(src) + " 100644 src/ex/pkg/Sample.java\n"))}, Build: manifest.Build{Network: manifest.NetworkNone, Steps: []manifest.StepRun{{Name: "fixture", Exit: 0}}}, Artifacts: manifest.Artifacts{App: manifest.File{Path: "sample.jar", SHA256: hash(jar), Size: int64(len(jar))}, Classpath: []string{"sample.jar"}, ClasspathSHA256: hash([]byte(hash(jar) + " sample.jar\n"))}, SourceIndex: manifest.SourceIndex{File: manifest.File{Path: "source-index.json", SHA256: hash(indexRaw), Size: int64(len(indexRaw))}, Methods: len(ix.Entries)}, Analysis: &manifest.Analysis{AnalysisID: hash(identity), Bundle: "bundle", ManifestSHA256: hash(meta), IdentitySHA256: hash(identity), Roots: "api"}}
	for _, e := range ix.Entries {
		if e.Binding == sourceindex.BindingBuildVerified {
			run.SourceIndex.Located++
		}
	}
	if err := run.Save(filepath.Join(work, "run-manifest.json")); err != nil {
		t.Fatal(err)
	}
	selected := []sourceindex.Entry{}
	for _, e := range ix.Entries {
		if e.Class == "ex.pkg.Sample" && (e.Name == "greet" || e.Name == "sum") {
			selected = append(selected, e)
		}
	}
	if len(selected) != 2 {
		t.Fatal("missing sample methods")
	}
	return work, &discovery{entries: selected}
}
func load(t *testing.T, dir string) (*state.Store, *state.Snapshot, Manifest, Context) {
	t.Helper()
	s, err := state.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	snap, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Get(context.Background(), snap.Run.ManifestSHA)
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := jsonx.Decode(raw, &m, false); err != nil {
		t.Fatal(err)
	}
	raw, err = s.Get(context.Background(), m.ContextSHA)
	if err != nil {
		t.Fatal(err)
	}
	var c Context
	if err := jsonx.Decode(raw, &c, false); err != nil {
		t.Fatal(err)
	}
	return s, snap, m, c
}
func TestOfflineReconPreparedSourceToPersistentCoverage(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	ctx := context.Background()
	if err := Start(ctx, Options{Work: work, State: dir, Limits: DefaultLimits(), Offline: true, Querier: q}); err != nil {
		t.Fatal(err)
	}
	if err := Resume(ctx, dir, nil); err != nil {
		t.Fatal(err)
	}
	s, snap, _, c := load(t, dir)
	if snap.Run.Status != "completed" || len(snap.Coverage) != 2 || len(snap.Attempts) != 2 || len(c.Entries) != 2 || len(c.Excerpts) != 2 || q.calls != 8 {
		t.Fatalf("unexpected Recon state: %+v", snap)
	}
	for _, unit := range snap.Coverage {
		if unit.Status != "planned" {
			t.Fatal("baseline silently checked source")
		}
	}
	if err := s.Verify(ctx, snap); err != nil {
		t.Fatal(err)
	}
	for _, excerpt := range c.Excerpts {
		raw, err := s.Get(ctx, excerpt.SHA)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		if strings.Join(lines[excerpt.Start-1:excerpt.End], "\n") != excerpt.Text {
			t.Fatal("source excerpt differs from archived file")
		}
	}
	before, _ := json.Marshal(snap)
	if err := Resume(ctx, dir, nil); err != nil {
		t.Fatal(err)
	}
	after, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repeated, _ := json.Marshal(after)
	if string(before) != string(repeated) {
		t.Fatal("resume changed completed coverage")
	}
}
func TestOutputRejectsHallucinationsAndInflatedCoverage(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := Start(context.Background(), Options{Work: work, State: dir, Limits: DefaultLimits(), Offline: true, Querier: q}); err != nil {
		t.Fatal(err)
	}
	_, _, _, c := load(t, dir)
	c.Declarations = []string{"untrusted caller controls only entry names"}
	c.Identity = contextIdentity(c)
	tests := []struct {
		name   string
		mutate func(*Output)
	}{
		{"stale context", func(o *Output) { o.InputIdentity = hash([]byte("old source")) }},
		{"hallucinated source", func(o *Output) { o.Coverage[0].Citations[0].Path = "../../etc/passwd" }},
		{"wrong source hash", func(o *Output) { o.Coverage[0].Citations[0].SHA = hash([]byte("wrong")) }},
		{"outside excerpt", func(o *Output) { o.Coverage[0].Citations[0].End = 100000 }},
		{"missing method", func(o *Output) { o.Coverage[0].EntryID = "invented" }},
		{"duplicate unit", func(o *Output) { o.Coverage = append(o.Coverage, o.Coverage[0]) }},
		{"dropped surface", func(o *Output) { o.Coverage = o.Coverage[:1] }},
		{"checked without work", func(o *Output) { o.Coverage[0].Status = "checked" }},
		{"invented authority", func(o *Output) { o.Assumptions[0].Text = "caller controls the entire host filesystem" }},
		{"lost declaration", func(o *Output) { o.Assumptions = nil }},
		{"lost static gap", func(o *Output) { o.Gaps = nil }},
		{"experimentally checked claim", func(o *Output) { o.Assumptions[0].Origin = "experimentally_checked" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			o := Baseline(c)
			test.mutate(&o)
			if err := o.Validate(c); err == nil {
				t.Fatal("ungrounded output accepted")
			}
		})
	}
}
func TestDeferredSourceAndFailedAdapterRemainVisible(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	limits := DefaultLimits()
	limits.MaxEntries = 1
	if err := Start(context.Background(), Options{Work: work, State: dir, Limits: limits, Offline: true, Querier: q}); err != nil {
		t.Fatal(err)
	}
	if err := Resume(context.Background(), dir, nil); err != nil {
		t.Fatal(err)
	}
	_, snap, _, c := load(t, dir)
	if c.DeferredCount != 1 || len(snap.Coverage) != 2 {
		t.Fatal("context limit dropped known coverage")
	}
	deferred := 0
	for _, unit := range snap.Coverage {
		if unit.Status == "deferred" {
			deferred++
		}
	}
	if deferred != 1 {
		t.Fatal("deferred surface was marked planned/checked")
	}
	_, q = fixture(t)
	q.bad = true
	badDir := filepath.Join(t.TempDir(), "bad")
	if err := Start(context.Background(), Options{Work: work, State: badDir, Limits: DefaultLimits(), Offline: true, Querier: q}); err == nil {
		t.Fatal("unusable graph evidence accepted")
	}
}
func TestPreparationTamperingFailsBeforeDiscovery(t *testing.T) {
	for _, member := range []string{"src/src/ex/pkg/Sample.java", "out/sample.jar", "source-index.json", "bundle/identity.json"} {
		t.Run(member, func(t *testing.T) {
			work, q := fixture(t)
			if err := os.WriteFile(filepath.Join(work, member), []byte("tampered"), 0600); err != nil {
				t.Fatal(err)
			}
			err := Start(context.Background(), Options{Work: work, State: filepath.Join(t.TempDir(), "state"), Limits: DefaultLimits(), Offline: true, Querier: q})
			if err == nil || q.calls != 0 {
				t.Fatal("corrupted preparation entered analysis")
			}
		})
	}
}
func TestPaginationLoopAndSymlinkRefused(t *testing.T) {
	work, q := fixture(t)
	q.paginate = true
	if err := Start(context.Background(), Options{Work: work, State: filepath.Join(t.TempDir(), "state"), Limits: DefaultLimits(), Offline: true, Querier: q}); err == nil {
		t.Fatal("cursor loop accepted")
	}
	dir := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare.ReadFile(dir, "escape", 4096); err == nil {
		t.Fatal("symlink source member accepted")
	}
	linkedRoot := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(dir, linkedRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare.ReadFile(linkedRoot, "escape", 4096); err == nil {
		t.Fatal("symlink read root accepted")
	}
	if _, err := prepare.ReadFile(dir, "../escape", 4096); err == nil {
		t.Fatal("relative escape accepted")
	}
}
func TestResumeCoverageAfterReconWithoutOriginalPreparation(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	ctx := context.Background()
	if err := Start(ctx, Options{Work: work, State: dir, Limits: DefaultLimits(), Offline: true, Querier: q}); err != nil {
		t.Fatal(err)
	}
	s, snap, _, _ := load(t, dir)
	// Simulate interruption after accepted Recon but before coverage projection.
	var task state.Task
	for _, item := range snap.Tasks {
		if item.ID == "recon" {
			task = item
		}
	}
	claim, err := s.Claim(ctx, snap.Run.ID, "recon", "first-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, *claim, "completed", task.InputSHA, ""); err != nil {
		t.Fatal(err)
	}
	moved := work + "-moved"
	if err := os.Rename(work, moved); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Rename(moved, work) })
	if err := Resume(ctx, dir, nil); err != nil {
		t.Fatal(err)
	}
	after, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.Run.Status != "completed" || len(after.Coverage) != 2 || q.calls != 8 || len(after.Attempts) != 2 {
		t.Fatal("resume repeated discovery/Recon instead of saved projection")
	}
}

type modelReplay struct {
	calls          int
	malformedFirst bool
}

func (p *modelReplay) Complete(_ context.Context, request llm.Request) (*llm.Result, error) {
	p.calls++
	var c Context
	inner, ok := envelope.Unwrap(request.Messages[1].Content)
	if !ok {
		return nil, errors.New("recon user message is not enveloped")
	}
	if err := jsonx.Decode([]byte(inner), &c, false); err != nil {
		return nil, err
	}
	if request.Role != "recon" || request.PromptRevision != PromptRevision || !request.JSONOutput {
		return nil, errors.New("wrong model protocol")
	}
	output := Baseline(c)
	output.Controls = append(output.Controls, Fact{Text: "Control applicability is still a model inference over this cited entry.", Origin: "model_inferred", Citations: []Citation{c.Excerpts[0].Citation}})
	if p.malformedFirst && p.calls == 1 {
		output.Coverage[0].Citations[0].Path = "invented.java"
	}
	raw, _ := json.Marshal(output)
	zero := state.Money(0)
	tokens := int64(20)
	return &llm.Result{ID: fmt.Sprintf("recon-replay-%d", p.calls), Model: request.Model, Provider: request.Provider, Content: string(raw), Cost: &zero, Tokens: &tokens, RawResponse: raw}, nil
}
func TestModelReconValidatesBeforeCoverageAndRetriesRemainBounded(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	now := time.Now()
	prices := pricing.Snapshot{Schema: pricing.SnapshotSchema, Source: "synthetic:test", Currency: "USD", RetrievedAt: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour), Routes: []pricing.Route{{Model: "recon-fixture", Provider: "local", Input: "0", Output: "0", Request: "0", Complete: true, ReasoningIncluded: true}}}
	priceRaw, _ := json.Marshal(prices)
	config := Config{Schema: "tekmerion-recon-model-1", Model: "recon-fixture", Provider: "local", InputTokenBound: 20000, MaxOutputTokens: 2000, MaxAttempts: 2, TimeoutSeconds: 1, AllowSourceContext: true}
	budget := state.BudgetConfig{Schema: state.BudgetSchema, Currency: "USD", Limit: state.Dollar, MaxRequests: 10, MaxTokens: 100000, WallTimeSeconds: 60}
	if err := Start(context.Background(), Options{Work: work, State: dir, Limits: DefaultLimits(), Model: &config, Prices: priceRaw, Budget: &budget, Querier: q}); err != nil {
		t.Fatal(err)
	}
	provider := &modelReplay{malformedFirst: true}
	if err := Resume(context.Background(), dir, provider); err != nil {
		t.Fatal(err)
	}
	s, snap, _, c := load(t, dir)
	if provider.calls != 2 || len(snap.Coverage) != 2 || snap.Budget.Requests != 2 || snap.Budget.Settled != 0 || snap.Run.Status != "completed" {
		t.Fatalf("model path bypassed validation/accounting: %+v", snap)
	}
	for _, attempt := range snap.Attempts {
		if attempt.TaskID == "recon" && attempt.Number == 1 && attempt.Outcome != "interrupted" {
			t.Fatal("hallucinated response accepted")
		}
	}
	text, err := Architecture(context.Background(), s, snap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "model\\_inferred") || !strings.Contains(text, "not checked coverage") {
		t.Fatalf("model authority/coverage was promoted: %s", text)
	}
	before, _ := json.Marshal(snap)
	if err := Resume(context.Background(), dir, nil); err != nil {
		t.Fatal(err)
	}
	after, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(after)
	if string(before) != string(raw) || provider.calls != 2 {
		t.Fatal("completed model Recon reran")
	}
	if c.PromptSHA != hash([]byte(prompt)) || c.CatalogueSHA != hash(catalogue) {
		t.Fatal("prompt/catalogue provenance lost")
	}
}
func TestLegacyProjectGapAndOriginalByteVerification(t *testing.T) {
	work, _ := fixture(t)
	path := filepath.Join(work, "run-manifest.json")
	run, err := manifest.LoadRun(path)
	if err != nil {
		t.Fatal(err)
	}
	// Reformatting the embedded JSON is harmless because original file bytes
	// are separately retained. A change in their semantics is not harmless.
	if _, err := prepare.Verify(work); err != nil {
		t.Fatal(err)
	}
	run.ProjectOriginal = nil
	if err := run.Save(path); err != nil {
		t.Fatal(err)
	}
	verified, err := prepare.Verify(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(verified.Gaps) != 1 {
		t.Fatal("legacy original-byte limitation hidden")
	}
	run.ProjectOriginal = []byte(`{}`)
	if err := run.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare.Verify(work); err == nil {
		t.Fatal("wrong original project hash accepted")
	}
}

func TestDocumentAndTestContextIsBoundedAndArchived(t *testing.T) {
	work, _ := fixture(t)
	verified, err := prepare.Verify(work)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		path := filepath.Join(work, "src", fmt.Sprintf("README-%d.md", i))
		if err := os.WriteFile(path, []byte("Declared usage and caller authority.\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := state.Create(context.Background(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := Context{Excerpts: []Excerpt{}, Gaps: []string{}}
	if err := addDocuments(context.Background(), s, verified, &c, DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	if len(c.Excerpts) != 4 || len(c.Gaps) != 1 {
		t.Fatal("documentation cap or deferred count lost")
	}
	for _, excerpt := range c.Excerpts {
		if excerpt.Kind != "documentation" {
			t.Fatal("document source kind lost")
		}
		if _, err := s.Get(context.Background(), excerpt.SHA); err != nil {
			t.Fatal("document full-file evidence not saved")
		}
	}
	// The outer preparation check rejects adding these documents to an already
	// prepared immutable source tree; context collection cannot silently rebind.
	if _, err := prepare.Verify(work); err == nil {
		t.Fatal("source additions after preparation accepted")
	}
}

func TestCoverageCanonicalIdentityKeepsSourceRevisionSeparate(t *testing.T) {
	prop, err := selectProperty("")
	if err != nil {
		t.Fatal(err)
	}
	c := Context{Repository: "https://example.invalid/repo", ScenarioSHA: hash([]byte("api scenario")), SourceSHA: hash([]byte("original source"))}
	entry := Entry{Method: sourceindex.Method{Class: "example.API", Name: "write", Descriptor: "(Ljava/lang/String;)V", ClassSHA256: hash([]byte("original class"))}, Subsystem: "example"}
	first, refs := canonicalUnit(c, entry, prop)
	c.SourceSHA = hash([]byte("changed source"))
	entry.Method.ClassSHA256 = hash([]byte("changed class"))
	entry.SelectionReason = "different human display bookkeeping"
	second, again := canonicalUnit(c, entry, prop)
	if first != second || refs != again {
		t.Fatal("coverage identity depends on source hashes or display data")
	}
	entry.Method.Descriptor = "([B)V"
	overload, _ := canonicalUnit(c, entry, prop)
	if overload == first {
		t.Fatal("overloaded API canonical identity collision")
	}
	c.ScenarioSHA = hash([]byte("another scenario"))
	other, _ := canonicalUnit(c, entry, prop)
	if other == overload {
		t.Fatal("scenarios collapsed into one unit")
	}
}
func TestThreatModelDeclarationsAreQuotable(t *testing.T) {
	obj := `{"principal": "An application calls the API.", "authority": "The caller chooses the output directory."}`
	for raw, want := range map[string][]string{
		`"Callers are trusted."`:      {"Callers are trusted."},
		`["first", "second"]`:         {"first", "second"},
		obj:                           {"An application calls the API.", "The caller chooses the output directory."},
		`{"a": "x", "b": {"c": "y"}}`: {`{"a": "x", "b": {"c": "y"}}`},
		`{"a": ""}`:                   {`{"a": ""}`},
		`["x", 1]`:                    {`["x", 1]`},
		`{}`:                          {`{}`},
	} {
		if got := declarations(json.RawMessage(raw)); !slices.Equal(got, want) {
			t.Errorf("declarations(%s) = %q, want %q", raw, got, want)
		}
	}
}

func TestEntriesRankByFilesystemEffectPath(t *testing.T) {
	for effect := range 2 {
		t.Run(fmt.Sprint(effect), func(t *testing.T) {
			work, q := fixture(t)
			q.effect = map[int]int{effect: 3}
			dir := filepath.Join(t.TempDir(), "state")
			limits := DefaultLimits()
			limits.MaxEntries = 1
			if err := Start(context.Background(), Options{Work: work, State: dir, Limits: limits, Offline: true, Querier: q}); err != nil {
				t.Fatal(err)
			}
			if err := Resume(context.Background(), dir, nil); err != nil {
				t.Fatal(err)
			}
			_, snap, _, c := load(t, dir)
			want := q.entries[effect]
			if len(c.Entries) != 1 || c.Entries[0].Method.Name != want.Name || c.Entries[0].EffectPathNodes != 3 || c.Entries[0].SourcePathNodes != 0 {
				t.Fatalf("entry reaching a filesystem effect was not selected first: %+v", c.Entries)
			}
			if !slices.Contains(c.Gaps, fcProp(t).effectGap()) {
				t.Fatal("ranking basis missing from gaps")
			}
			if len(snap.Coverage) != 2 {
				t.Fatal("unranked entry lost its coverage unit")
			}
		})
	}
}

func TestDeclaredSourcesFilterEntries(t *testing.T) {
	scope := json.RawMessage(`{"lower_trust_sources":[{"declared_class_prefix":"java.util.zip.ZipEntry","methods":["getName"]}]}`)
	for _, tc := range []struct {
		effect, source map[int]int
		planned        int // entry index, -1 for none
	}{
		{map[int]int{0: 1, 1: 4}, map[int]int{1: 2}, 1},
		{map[int]int{0: 1}, map[int]int{1: 2}, -1},
		{map[int]int{0: 3, 1: 1}, map[int]int{0: 1, 1: 4}, 0},
	} {
		work, q := fixtureScope(t, scope)
		q.effect, q.source = tc.effect, tc.source
		dir := filepath.Join(t.TempDir(), "state")
		if err := Start(context.Background(), Options{Work: work, State: dir, Limits: DefaultLimits(), Offline: true, Querier: q}); err != nil {
			t.Fatal(err)
		}
		if err := Resume(context.Background(), dir, nil); err != nil {
			t.Fatal(err)
		}
		_, snap, _, c := load(t, dir)
		if !slices.Contains(c.Gaps, fcProp(t).sourceGap()) || slices.Contains(c.Gaps, fcProp(t).effectGap()) {
			t.Fatal("source filter basis missing from gaps")
		}
		names := []string{}
		for _, e := range c.Entries {
			names = append(names, e.Method.Name)
		}
		if tc.planned < 0 && len(c.Entries) != 0 || tc.planned >= 0 && (len(c.Entries) == 0 || c.Entries[0].Method.Name != q.entries[tc.planned].Name) {
			t.Fatalf("effect %v source %v: context entries %v", tc.effect, tc.source, names)
		}
		outside := 0
		for _, unit := range snap.Coverage {
			if unit.Reason == fcProp(t).outsideReason() {
				outside++
				if unit.Status != "deferred" {
					t.Fatal("excluded entry was not deferred")
				}
			}
		}
		if len(snap.Coverage) != 2 || outside != 2-len(c.Entries) {
			t.Fatalf("excluded entries not kept as deferred units: %d of %d", outside, len(snap.Coverage))
		}
		for _, e := range c.Entries {
			if e.Witness != nil {
				t.Fatal("witness paths entered the Recon model context")
			}
		}
		s, _, _, _ := load(t, dir)
		for _, unit := range snap.Coverage {
			raw, err := s.Get(context.Background(), unit.PayloadSHA)
			if err != nil {
				t.Fatal(err)
			}
			var p UnitPayload
			if err := jsonx.Decode(raw, &p, false); err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, w := range p.Entry.Witness {
				names := []string{}
				for _, m := range w.Methods {
					names = append(names, m.Method.Name)
				}
				got = append(got, fmt.Sprintf("%s:%s+%d", w.Kind, strings.Join(names, ">"), w.Unresolved))
			}
			want := ""
			if unit.Status == "planned" {
				i := slices.IndexFunc(q.entries, func(e sourceindex.Entry) bool { return e.Name == p.Entry.Method.Name })
				path := func(kind string, n int, last string, unresolved int) string {
					w := kind + ":" + q.entries[i].Name
					for k := 1; k < n-1; k++ {
						w += fmt.Sprintf(">mid_%d_%d", i, k)
					}
					if n > 1 && last != "" {
						w += ">" + last
					}
					if n == 1 {
						unresolved = 0
					}
					return fmt.Sprintf("%s+%d", w, unresolved)
				}
				want = path(WitnessSource, tc.source[i], "", 1) + "," + path(WitnessEffect, tc.effect[i], fmt.Sprintf("sink_%d", i), 0)
			}
			if strings.Join(got, ",") != want {
				t.Fatalf("unit %s witness %v, want %s", unit.Status, got, want)
			}
		}
		if tc.planned >= 0 && !slices.Contains(c.Gaps, "some witness path nodes have no method record; they are left out of unit witness paths") {
			t.Fatal("unresolved witness nodes not reported")
		}
	}
}

func TestResearchScopeIsStrict(t *testing.T) {
	for _, raw := range []string{`{"lower_trust_source":[]}`, `{"lower_trust_sources":[{"declared_class_prefix":"","methods":["getName"]}]}`, `{"lower_trust_sources":[{"declared_class_prefix":"x","methods":[]}]}`} {
		if _, err := researchScope(json.RawMessage(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if s, err := researchScope(nil); err != nil || len(s.LowerTrustSources) != 0 {
		t.Fatal("absent scope must declare nothing")
	}
}

func TestWitnessPathsPreferEffectsThroughSource(t *testing.T) {
	effect := map[string][][]string{
		"r1": {{"r1", "bzip", "out"}, {"r1", "zip", "zipfile"}, {"r1", "zip", "ifIncluded", "extractFile"}, {"r1", "tar", "x"}},
		"r2": {{"r2", "zip", "y", "z", "w"}, {"r2", "a"}},
	}
	sources := map[string][][]string{"r1": {{"r1", "zip"}, {"r1", "tar", "tar2", "entry"}}, "r2": {{"r2", "zip", "name", "get"}}}
	src, eff := witnessPaths([]string{"r1", "r2"}, effect, sources)
	if fmt.Sprint(src) != "[[r1 zip] [r1 tar tar2 entry]]" {
		t.Fatalf("source witnesses %v", src)
	}
	// Paths through a method that reaches a source come first, then shorter.
	if fmt.Sprint(eff) != "[[r1 tar x] [r1 zip zipfile] [r1 zip ifIncluded extractFile] [r1 bzip out]]" {
		t.Fatalf("effect witnesses %v", eff)
	}
	_, eff = witnessPaths([]string{"r1"}, effect, nil)
	if fmt.Sprint(eff) != "[[r1 bzip out] [r1 tar x] [r1 zip zipfile] [r1 zip ifIncluded extractFile]]" {
		t.Fatalf("effect witnesses without sources %v", eff)
	}
}

func TestSelectEntriesOrder(t *testing.T) {
	entries := []Entry{{ID: "a", RootNodes: []string{"r-a"}}, {ID: "b", RootNodes: []string{"r-b1", "r-b2"}}, {ID: "c", RootNodes: []string{"r-c"}}, {ID: "d", RootNodes: []string{"r-d"}}}
	order := func() string {
		got := []string{}
		for _, e := range entries {
			got = append(got, fmt.Sprintf("%s%d/%d", e.ID, e.EffectPathNodes, e.SourcePathNodes))
		}
		return strings.Join(got, ",")
	}
	selectEntries(entries, map[string]int{"r-b1": 5, "r-b2": 2, "r-c": 2, "r-d": 1}, nil, nil, nil)
	if got := order(); got != "d1/0,b2/0,c2/0,a0/0" {
		t.Fatalf("effect order %s", got)
	}
	selectEntries(entries, map[string]int{"r-a": 1, "r-b2": 2, "r-c": 4, "r-d": 1}, map[string]int{"r-a": 5, "r-b1": 1, "r-c": 1}, nil, nil)
	if got := order(); got != "b2/1,c4/1,a1/5,d1/0" || !entries[3].outside {
		t.Fatalf("source order %s", got)
	}
}

// TestSelectEntriesDelegationTarget checks that an effect-less entry named as a
// delegation target ranks above the effect-less accessors it would otherwise
// sort beside in identity order, while never outranking an entry with an effect
// path and never rescuing an entry the declared-source filter places outside.
func TestSelectEntriesDelegationTarget(t *testing.T) {
	ids := func(entries []Entry) string {
		got := []string{}
		for _, e := range entries {
			got = append(got, e.ID)
		}
		return strings.Join(got, ",")
	}
	// No declared sources. "a-getter" sorts first by identity but has no effect
	// path; "z-sink" and "a-low" have no effect path but are delegation targets,
	// so they rank ahead of the accessors, ordered by closure rank (z-sink 0
	// before a-low 5) not identity; "m-effect" has an effect path and leads;
	// "n-effect" has an effect path and is also a named target, but keeps its
	// effect rank (the target mark only lifts effect-less entries).
	entries := []Entry{
		{ID: "a-getter", RootNodes: []string{"r-a"}},
		{ID: "z-sink", RootNodes: []string{"r-z"}},
		{ID: "m-effect", RootNodes: []string{"r-m"}},
		{ID: "n-effect", RootNodes: []string{"r-n"}},
		{ID: "b-getter", RootNodes: []string{"r-b"}},
		{ID: "a-low", RootNodes: []string{"r-l"}},
	}
	targets := map[string]int{"z-sink": 0, "a-low": 5, "n-effect": 0}
	selectEntries(entries, map[string]int{"r-m": 1, "r-n": 2}, nil, nil, targets)
	if got := ids(entries); got != "m-effect,n-effect,z-sink,a-low,a-getter,b-getter" {
		t.Fatalf("delegation order %s", got)
	}
	flag := map[string]bool{}
	for _, e := range entries {
		flag[e.ID] = e.DelegationTarget
	}
	if !flag["z-sink"] || !flag["a-low"] || flag["n-effect"] || flag["a-getter"] {
		t.Fatalf("delegation flags %v", flag)
	}
	// With declared sources, an effect-less target gets no source path either,
	// so it stays outside (last) rather than being rescued into the context.
	entries = []Entry{
		{ID: "z-sink", RootNodes: []string{"r-z"}},
		{ID: "p-both", RootNodes: []string{"r-p"}},
	}
	selectEntries(entries, map[string]int{"r-p": 1}, map[string]int{"r-p": 1}, nil, map[string]int{"z-sink": 0})
	if got := ids(entries); got != "p-both,z-sink" || !entries[1].outside {
		t.Fatalf("source-mode target order %s outside=%v", got, entries[1].outside)
	}
}

// fcProp returns the file-confinement catalogue property for assertions.
func fcProp(t *testing.T) Property {
	t.Helper()
	p, err := selectProperty("")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCalleeContextGapWithFlag(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := Start(context.Background(), Options{Work: work, State: dir, Limits: DefaultLimits(), Offline: true, CalleeContext: true, Querier: q}); err != nil {
		t.Fatal(err)
	}
	_, _, _, c := load(t, dir)
	gap := false
	for _, g := range c.Gaps {
		if strings.Contains(g, "callee closure") {
			gap = true
		}
	}
	if !gap {
		t.Error("callee-closure gap not recorded when -callees is set")
	}
	// The sanitizer-named helper (callee-quote) is ordered before the other.
	if err := Resume(context.Background(), dir, nil); err != nil {
		t.Fatal(err)
	}
	s, snap, _, _ := load(t, dir)
	found := false
	for _, u := range snap.Coverage {
		if u.Status != "planned" {
			continue
		}
		raw, err := s.Get(context.Background(), u.PayloadSHA)
		if err != nil {
			t.Fatal(err)
		}
		var p UnitPayload
		if err := jsonx.Decode(raw, &p, false); err != nil {
			t.Fatal(err)
		}
		for _, w := range p.Entry.Witness {
			if w.Kind != WitnessCallee {
				continue
			}
			found = true
			// Then the helper class's configuring constructor (the trivial
			// delegating one and a prefix-matched other class are dropped).
			if len(w.Methods) != 3 || w.Methods[0].Method.Name != "callee_quote" || w.Methods[1].Method.Name != "ctor_config" || w.Methods[2].Method.Name != "callee_shell" {
				t.Fatalf("callee witness order = %+v", w.Methods)
			}
		}
	}
	if !found {
		t.Error("no callee witness attached with -callees")
	}
}

func TestCalleeContextOffByDefault(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := Start(context.Background(), Options{Work: work, State: dir, Limits: DefaultLimits(), Offline: true, Querier: q}); err != nil {
		t.Fatal(err)
	}
	if err := Resume(context.Background(), dir, nil); err != nil {
		t.Fatal(err)
	}
	_, snap, _, c := load(t, dir)
	for _, g := range c.Gaps {
		if strings.Contains(g, "callee closure") {
			t.Fatal("callee-closure gap recorded without -callees")
		}
	}
	for _, u := range snap.Coverage {
		raw, err := s2get(t, dir, u.PayloadSHA)
		if err != nil || raw == nil {
			continue
		}
		var p UnitPayload
		if jsonx.Decode(raw, &p, false) != nil {
			continue
		}
		for _, w := range p.Entry.Witness {
			if w.Kind == WitnessCallee {
				t.Fatal("callee witness attached without -callees")
			}
		}
	}
}

func s2get(t *testing.T, dir, sha string) ([]byte, error) {
	t.Helper()
	s, err := state.Open(context.Background(), dir)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.Get(context.Background(), sha)
}

func TestNegativeSpaceLeads(t *testing.T) {
	work, q := fixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := Start(context.Background(), Options{Work: work, State: dir, Limits: DefaultLimits(), Offline: true, Querier: q}); err != nil {
		t.Fatal(err)
	}
	_, _, _, c := load(t, dir)
	if len(c.NegativeSpace) == 0 {
		t.Fatal("catalogue negative-space questions not supplied to the Recon context")
	}
	base := Baseline(c)
	cite := base.Coverage[0].Citations[0]
	good := func() Lead {
		return Lead{Question: c.NegativeSpace[0], EntryID: base.Coverage[0].EntryID, Status: "dormant", Observation: "no containment check before the write", Citations: []Citation{cite}}
	}
	o := base
	dark := good()
	dark.Question, dark.Status, dark.Citations = c.NegativeSpace[1], "dark", nil
	o.Leads = []Lead{good(), dark}
	if err := o.Validate(c); err != nil {
		t.Fatalf("grounded leads rejected: %v", err)
	}
	// Leads never seed coverage: the projection is built from coverage only.
	if len(o.Coverage) != len(base.Coverage) {
		t.Fatal("leads changed coverage")
	}
	for name, mutate := range map[string]func(*Lead){
		"paraphrased question": func(l *Lead) { l.Question = "is there containment?" },
		"unknown entry":        func(l *Lead) { l.EntryID = "invented" },
		"bad status":           func(l *Lead) { l.Status = "confirmed" },
		"empty observation":    func(l *Lead) { l.Observation = " " },
		"uncited dormant":      func(l *Lead) { l.Citations = nil },
		"outside excerpt":      func(l *Lead) { l.Citations[0].End = 100000 },
	} {
		o := base
		l := good()
		l.Citations = append([]Citation{}, l.Citations...)
		mutate(&l)
		o.Leads = []Lead{l}
		if err := o.Validate(c); err == nil {
			t.Errorf("%s: invalid lead accepted", name)
		}
	}
	o = base
	o.Leads = []Lead{good(), good()}
	if err := o.Validate(c); err == nil {
		t.Error("duplicate lead accepted")
	}
}
