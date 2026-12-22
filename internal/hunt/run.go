package hunt

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/gateway"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/llm/envelope"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/pricing"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

type Job struct {
	TaskID     string `json:"task_id"`
	TriageID   string `json:"triage_task_id"`
	ContextSHA string `json:"context_sha256"`
}
type Manifest struct {
	Schema        string            `json:"schema_version"`
	Mode          string            `json:"mode"`
	Property      string            `json:"property"`
	ParentSHA     string            `json:"parent_snapshot_sha256"`
	ParentRunID   string            `json:"parent_run_id"`
	PreparedSHA   string            `json:"prepared_manifest_sha256"`
	PromptSHA     string            `json:"prompt_sha256"`
	Work          string            `json:"prepared_work"`
	Binary        string            `json:"ariadne_binary"`
	SeedsSHA      string            `json:"coverage_seeds_sha256"`
	Jobs          []Job             `json:"jobs"`
	DeferredUnits []string          `json:"deferred_unit_ids"`
	SelectedUnits []string          `json:"selected_unit_ids,omitempty"`
	SAST          *SASTProvenance   `json:"sast,omitempty"`
	Intake        *IntakeProvenance `json:"intake,omitempty"`
	// HeldOutExemplars copies the parent Recon's ablated exemplar CVE ids
	// (recon.Manifest.HeldOutExemplars): this run's prompt omits them, and
	// export reports the run as held-out by ablation.
	HeldOutExemplars []string `json:"held_out_exemplars,omitempty"`
}

// property is the catalogue property as this run rendered it: held-out
// exemplars removed.
func (m Manifest) property() (recon.Property, error) {
	return recon.SelectHeldOut(m.Property, m.HeldOutExemplars)
}

// SelectProperty exposes Manifest.property to other packages (export).
func (m Manifest) SelectProperty() (recon.Property, error) { return m.property() }

type Config recon.Config

// Replay maps unit IDs to recorded outputs. The same strict validation applies
// to model and replay input; offline mode creates no semantic observations.
type Replay struct {
	Schema  string                     `json:"schema_version"`
	Outputs map[string]json.RawMessage `json:"outputs"`
}
type Options struct {
	Recon, Work, State, Binary string
	MaxUnits                   int
	Units                      []string // optional planned unit IDs; others are deferred
	Offline                    bool
	Replay                     []byte
	Model                      *Config
	Prices                     []byte
	Budget                     *state.BudgetConfig
	SAST                       []byte     // optional SARIF 2.1.0; selects planned units whose source a mapped sink hits
	Prior                      *PriorSAST // optional earlier -sast Hunt run; its dormant sinks reached now are reported as reopened
	Intake                     *Intake    // optional CVE intake; its corrective patch selects the units (confirmation stage)
}

func put(ctx context.Context, s *state.Store, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	a, err := s.Put(ctx, b, "application/json")
	if err != nil {
		return "", err
	}
	return a.SHA, nil
}
func decode(ctx context.Context, s *state.Store, sha string, v any) error {
	b, err := s.Get(ctx, sha)
	if err != nil {
		return err
	}
	return jsonx.Decode(b, v, false)
}

// Start creates an explicit derived run and a finite queue. The parent's ledger
// is archived separately, not charged again or treated as a replenished budget.
// No model or reachability query is executed while constructing this queue.
func Start(ctx context.Context, o Options) error {
	modes := 0
	if o.Offline {
		modes++
	}
	if o.Replay != nil {
		modes++
	}
	if o.Model != nil {
		modes++
	}
	if modes != 1 || o.MaxUnits < 1 || o.MaxUnits > 64 {
		return fmt.Errorf("select one Hunt mode and max-units in 1..64")
	}
	if len(o.Units) > o.MaxUnits {
		return fmt.Errorf("%d units selected but max-units is %d", len(o.Units), o.MaxUnits)
	}
	if o.Model != nil {
		c := o.Model
		if c.Schema != "tekmerion-hunt-model-1" || !c.AllowSourceContext || o.Budget == nil || c.Model == "" || c.Provider == "" || c.MaxAttempts < 1 || c.MaxAttempts > 5 || c.TimeoutSeconds < 1 || c.TimeoutSeconds > llm.MaxTimeoutSeconds || c.InputTokenBound <= 0 || c.MaxOutputTokens <= 0 {
			return fmt.Errorf("model Hunt requires bounded settings, source permission and its own explicit budget")
		}
		if err := llm.CheckReasoning(c.MaxOutputTokens, c.ReasoningMaxTokens, c.ReasoningEffort); err != nil {
			return err
		}
		p, err := pricing.ParseSnapshot(o.Prices)
		if err != nil {
			return err
		}
		if _, _, _, err = pricing.Bound(p, c.Model, c.Provider, c.InputTokenBound, c.MaxOutputTokens, time.Now()); err != nil {
			return err
		}
	}
	if o.Budget != nil {
		if err := o.Budget.Validate(); err != nil {
			return err
		}
	}
	var replay Replay
	if o.Replay != nil {
		if err := jsonx.Decode(o.Replay, &replay, false); err != nil {
			return err
		}
		if replay.Schema != "tekmerion-hunt-replay-1" {
			return fmt.Errorf("unsupported Hunt replay schema")
		}
	}
	parent, err := state.Open(ctx, o.Recon)
	if err != nil {
		return err
	}
	defer parent.Close()
	snap, err := parent.Snapshot(ctx)
	if err != nil {
		return err
	}
	if snap.Run.Status != "completed" {
		return fmt.Errorf("Hunt requires completed Recon")
	}
	if err := parent.Verify(ctx, snap); err != nil {
		return err
	}
	var rm recon.Manifest
	if err := decode(ctx, parent, snap.Run.ManifestSHA, &rm); err != nil {
		return err
	}
	if rm.Schema != recon.RunSchema {
		return fmt.Errorf("Hunt parent must be Recon")
	}
	var rc recon.Context
	if err := decode(ctx, parent, rm.ContextSHA, &rc); err != nil {
		return err
	}
	property, err := recon.SelectHeldOut(rc.Property, rm.HeldOutExemplars)
	if err != nil {
		return err
	}
	var architecture recon.Output
	found := false
	for _, a := range snap.Attempts {
		if a.TaskID == "coverage" && a.Outcome == "completed" {
			var projection recon.Projection
			if err := decode(ctx, parent, a.ResultSHA, &projection); err != nil {
				return err
			}
			raw, err := parent.Get(ctx, projection.OutputSHA)
			if err != nil {
				return err
			}
			architecture, err = recon.ParseOutput(raw, rc)
			if err != nil {
				return err
			}
			found = true
		}
	}
	if !found {
		return fmt.Errorf("Recon has no validated coverage projection")
	}
	v, err := prepare.Verify(o.Work)
	if err != nil {
		return err
	}
	if v.Run.Analysis == nil || hash(v.RawManifest) != rm.PreparedSHA || rc.PreparedSHA != rm.PreparedSHA || rc.SourceSHA != v.Run.Source.TreeSHA256 || rc.AppSHA != v.Run.Artifacts.App.SHA256 || rc.AnalysisID != v.Run.Analysis.AnalysisID {
		return fmt.Errorf("prepared target differs from Recon; run Recon on new evidence")
	}
	o.Work, err = filepath.Abs(o.Work)
	if err != nil {
		return err
	}
	if o.Binary != "" {
		o.Binary, err = filepath.Abs(o.Binary)
		if err != nil {
			return err
		}
	}
	if o.Intake != nil && (o.SAST != nil || len(o.Units) > 0 || o.Prior != nil) {
		return fmt.Errorf("-intake selects units itself; it excludes -sast, -semgrep-rules, -unit and -reopen")
	}
	if o.Intake != nil && o.Intake.PreparedSHA != "" && o.Intake.PreparedSHA != rm.PreparedSHA {
		return fmt.Errorf("intake inspected prepared build %s, but this Recon run is on %s", o.Intake.PreparedSHA, rm.PreparedSHA)
	}
	s, err := state.Create(ctx, o.State)
	if err != nil {
		return err
	}
	defer s.Close()
	for _, a := range snap.Artifacts {
		raw, err := parent.Get(ctx, a.SHA)
		if err != nil {
			return err
		}
		if _, err := s.Put(ctx, raw, a.MediaType); err != nil {
			return err
		}
	}
	parentSHA, err := put(ctx, s, snap)
	if err != nil {
		return err
	}
	var sastProv *SASTProvenance
	if o.Prior != nil && o.SAST == nil {
		return fmt.Errorf("-reopen requires -sast")
	}
	var intakeProv *IntakeProvenance
	if o.SAST != nil || o.Intake != nil {
		if len(o.Units) > 0 {
			return fmt.Errorf("-sast and -unit are mutually exclusive")
		}
		// Advisory-guided confirmation (no patch) may promote units Recon
		// deferred when the advisory names their methods; every other selector
		// chooses among planned units only.
		advisoryOnly := o.Intake != nil && o.Intake.Patch == nil && (o.Intake.Stage == "" || o.Intake.Stage == StageConfirmation)
		pool, err := loadUnitPool(ctx, s, o.Work, snap.Coverage, advisoryOnly)
		if err != nil {
			return err
		}
		spans, classes, methods, ix := pool.Spans, pool.Classes, pool.Methods, pool.Index
		if o.Intake != nil {
			if o.Intake.Patch != nil {
				if _, err := s.Put(ctx, o.Intake.Patch, "text/x-diff"); err != nil {
					return err
				}
			}
			if o.Intake.VariantSARIF != nil {
				if _, err := s.Put(ctx, o.Intake.VariantSARIF, "application/sarif+json"); err != nil {
					return err
				}
			}
			bundle, analysisID := filepath.Join(o.Work, "bundle"), rc.AnalysisID
			for _, a := range o.Intake.Advisory {
				if _, err := s.Put(ctx, a.Text, "text/plain"); err != nil {
					return err
				}
			}
			g := &intakeGraph{Index: ix, Classes: classes, Methods: methods, Entries: pool.Entries, Outside: pool.Outside, Paths: pool.Paths, Callers: func() (map[ariadne.GraphMethod][]ariadne.GraphMethod, error) {
				return ariadne.MethodCallers(bundle, analysisID)
			}}
			units, prov, err := selectIntake(o.Intake, property, spans, g)
			if err != nil {
				return err
			}
			o.Units = units
			intakeProv = &prov
			promote(snap.Coverage, units, pool.Outside)
		} else {
			sarifSHA := hash(o.SAST)
			if _, err := s.Put(ctx, o.SAST, "application/sarif+json"); err != nil {
				return err
			}
			units, prov, err := selectSAST(o.SAST, sarifSHA, property, spans, o.Prior)
			if err != nil {
				return err
			}
			o.Units = units
			sastProv = &prov
		}
	}
	seeds := []state.CoverageSeed{}
	for _, u := range snap.Coverage {
		seeds = append(seeds, u.CoverageSeed)
	}
	seedsSHA, err := put(ctx, s, seeds)
	if err != nil {
		return err
	}
	// restrict is true when a filter (-unit or -sast) is active, so an active
	// but empty selection defers every unit instead of taking the first wave.
	restrict := len(o.Units) > 0 || o.SAST != nil || o.Intake != nil

	m := Manifest{Schema: RunSchema, Mode: "hunt-offline", ParentSHA: parentSHA, ParentRunID: snap.Run.ID, PreparedSHA: rm.PreparedSHA, PromptSHA: hash([]byte(promptFor(property))), Property: property.ID, Work: o.Work, Binary: o.Binary, SeedsSHA: seedsSHA, Jobs: []Job{}, DeferredUnits: []string{}, SAST: sastProv, Intake: intakeProv, HeldOutExemplars: rm.HeldOutExemplars}
	if o.Replay != nil {
		m.Mode = "hunt-replay"
	}
	if o.Model != nil {
		m.Mode = "hunt-model"
	}
	if _, err := s.Put(ctx, []byte(promptFor(property)), "text/plain"); err != nil {
		return err
	}
	var adv *AdvisoryContext
	if o.Intake != nil {
		adv = advisoryContext(o.Intake.CVE, o.Intake.Advisory)
		if adv != nil && m.Intake != nil {
			m.Intake.AdvisoryShown = adv.SourceSHAs
		}
	}
	tasks := []state.TaskInput{{ID: "coverage", Stage: "coverage", InputSHA: seedsSHA}}
	selected := map[string]bool{}
	wanted := map[string]bool{}
	for _, id := range o.Units {
		if wanted[id] {
			return fmt.Errorf("unit selected twice: %s", id)
		}
		wanted[id] = true
	}
	planned := map[string]bool{}
	for _, u := range snap.Coverage {
		if u.Status == "planned" {
			planned[u.ID] = true
		}
	}
	for _, id := range o.Units {
		if !planned[id] {
			return fmt.Errorf("selected unit is not a planned Recon unit: %s", id)
		}
	}
	m.SelectedUnits = append([]string(nil), o.Units...)
	order := snap.Coverage
	if o.Intake != nil {
		// An intake ranks its selection: the wave takes it in that order.
		order = rankedCoverage(snap.Coverage, o.Units)
	}
	for _, u := range order {
		if u.Status != "planned" {
			continue
		}
		if len(m.Jobs) >= o.MaxUnits || (restrict && !wanted[u.ID]) {
			m.DeferredUnits = append(m.DeferredUnits, u.ID)
			continue
		}
		var unit recon.UnitPayload
		if err := decode(ctx, s, u.PayloadSHA, &unit); err != nil {
			return err
		}
		c, err := buildContext(ctx, s, v, rc, property, architecture, u.CoverageSeed, unit)
		if err != nil {
			return err
		}
		if adv != nil {
			withAdvisory(&c, adv)
		}
		csha, err := put(ctx, s, c)
		if err != nil {
			return err
		}
		taskID := fmt.Sprintf("hunt-%03d", len(m.Jobs)+1)
		triageID := fmt.Sprintf("triage-%03d", len(m.Jobs)+1)
		var inputSHA string
		if o.Model == nil {
			raw := replay.Outputs[u.ID]
			if o.Offline {
				raw, _ = json.Marshal(Output{Schema: ResultSchema, InputIdentity: c.Identity, Conclusion: "deferred", Reason: "offline mode performs no semantic Hunt; source context is ready for model or recorded review", Checks: []Check{}, Candidates: []Candidate{}, Gaps: c.Gaps})
			} else if raw == nil {
				return fmt.Errorf("replay missing selected unit %s", u.ID)
			}
			a, err := s.Put(ctx, raw, "application/json")
			if err != nil {
				return err
			}
			inputSHA = a.SHA
		} else {
			config := o.Model
			b, _ := json.Marshal(c)
			if config.InputTokenBound < int64(len(promptFor(property))+len(b)+256) {
				return fmt.Errorf("Hunt token ceiling must cover source context bytes plus framing")
			}
			prices, err := s.Put(ctx, o.Prices, "application/json")
			if err != nil {
				return err
			}
			req := llm.Request{Role: "hunt", Model: config.Model, Provider: config.Provider, ExpectedModel: config.ExpectedModel, ExpectedProvider: config.ExpectedProvider, PromptRevision: PromptRevision, Messages: []llm.Message{{Role: "system", Content: promptFor(property)}, {Role: "user", Content: envelope.WrapVerbatim(envelope.Nonce(), "hunt-context", string(b))}}, InputTokenBound: config.InputTokenBound, MaxOutputTokens: config.MaxOutputTokens, ReasoningMaxTokens: config.ReasoningMaxTokens, ReasoningEffort: config.ReasoningEffort, JSONOutput: true}
			if config.UseJSONSchema {
				req.ResponseSchema = ResponseSchema(property, c)
			}
			t := gateway.Task{Schema: gateway.TaskSchema, Request: req, PricingSHA: prices.SHA, MaxAttempts: config.MaxAttempts, TimeoutSeconds: config.TimeoutSeconds}
			raw, _ := json.Marshal(t)
			if _, err := gateway.Parse(raw); err != nil {
				return err
			}
			inputSHA, err = put(ctx, s, t)
			if err != nil {
				return err
			}
		}
		m.Jobs = append(m.Jobs, Job{TaskID: taskID, TriageID: triageID, ContextSHA: csha})
		tasks = append(tasks, state.TaskInput{ID: taskID, Stage: "hunt", InputSHA: inputSHA, Paid: o.Model != nil}, state.TaskInput{ID: triageID, Stage: "triage", InputSHA: csha})
		selected[u.ID] = true
	}
	for id := range replay.Outputs {
		if !selected[id] {
			return fmt.Errorf("replay supplied unknown or unselected unit %s", id)
		}
	}
	fresh, err := prepare.Verify(o.Work)
	if err != nil {
		return err
	}
	if hash(fresh.RawManifest) != rm.PreparedSHA {
		return fmt.Errorf("preparation changed while snapshotting Hunt")
	}
	manifestSHA, err := put(ctx, s, m)
	if err != nil {
		return err
	}
	if o.Budget != nil {
		_, err = s.StartBudget(ctx, manifestSHA, tasks, *o.Budget)
	} else {
		_, err = s.Start(ctx, manifestSHA, tasks)
	}
	return err
}

// orderByReferences puts the entry method first, then methods referenced from
// already ordered method bodies (breadth-first, so direct callees precede their
// own callees), then every other method. A reference is a name followed by an
// argument list; it selects methods with that name and the same parameter
// count. Methods of a nested class are eligible only once the class is
// activated: a named nested class by a reference to its simple name (new
// Unpacker(...) selects its constructors; Unpacker.x also activates it), an
// anonymous class (Outer$1) by being declared inside an ordered method's lines.
// On activation the class's methods matching earlier references are queued.
// Within a level the entry's class comes first, then name/descriptor/class
// order. This is a deterministic source heuristic, not a call graph: it keeps
// every same-arity overload, cannot resolve receiver types and may match names
// in comments or strings. It orders context; it is not evidence of a call.
func orderByReferences(entries []sourceindex.Entry, class, name, descriptor string, body func(sourceindex.Entry) (string, bool)) []sourceindex.Entry {
	sorted := append([]sourceindex.Entry{}, entries...)
	key := func(e sourceindex.Entry) string {
		rank := "1"
		if e.Class == class {
			rank = "0"
		}
		return rank + "\x00" + e.Name + e.Descriptor + "\x00" + e.Class
	}
	sort.SliceStable(sorted, func(i, j int) bool { return key(sorted[i]) < key(sorted[j]) })
	simple := func(c string) string { return c[strings.LastIndexAny(c, ".$")+1:] }
	anonymous := func(c string) bool {
		n := simple(c)
		return n != "" && strings.Trim(n, "0123456789") == ""
	}
	refName := func(e sourceindex.Entry) string {
		if e.Name == "<init>" && e.Class != class {
			return simple(e.Class)
		}
		return e.Name
	}
	type ref struct {
		name  string
		arity int
	}
	byRef := map[ref][]int{}
	byClass := map[string][]int{}
	for i, e := range sorted {
		r := ref{refName(e), descriptorArity(e.Descriptor)}
		byRef[r] = append(byRef[r], i)
		byClass[e.Class] = append(byClass[e.Class], i)
	}
	active := map[string]bool{class: true}
	seen := map[ref]bool{}
	used := make([]bool, len(sorted))
	order := []sourceindex.Entry{}
	queue := []int{}
	push := func(i int) {
		if !used[i] {
			used[i] = true
			queue = append(queue, i)
		}
	}
	activate := func(c string) {
		if active[c] {
			return
		}
		active[c] = true
		for _, i := range byClass[c] {
			if seen[ref{refName(sorted[i]), descriptorArity(sorted[i].Descriptor)}] {
				push(i)
			}
		}
	}
	for i, e := range sorted {
		if e.Class == class && e.Name == name && e.Descriptor == descriptor {
			push(i)
		}
	}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		cur := sorted[i]
		order = append(order, cur)
		text, ok := body(cur)
		if !ok {
			continue
		}
		for _, m := range referencePattern.FindAllStringSubmatchIndex(text, -1) {
			r := ref{text[m[2]:m[3]], callArity(text, m[1]-1)}
			seen[r] = true
			for _, j := range byRef[r] {
				if c := sorted[j].Class; c != class && !anonymous(c) && sorted[j].Name == "<init>" {
					activate(c)
				}
				if active[sorted[j].Class] {
					push(j)
				}
			}
		}
		for _, m := range qualifierPattern.FindAllStringSubmatch(text, -1) {
			for c := range byClass {
				if c != class && !anonymous(c) && simple(c) == m[1] {
					activate(c)
				}
			}
		}
		if cur.Path != nil && cur.LineStart != nil && cur.LineEnd != nil {
			for c, idx := range byClass {
				if !anonymous(c) || active[c] {
					continue
				}
				for _, j := range idx {
					e := sorted[j]
					if e.Path != nil && *e.Path == *cur.Path && e.LineStart != nil && e.LineEnd != nil && *e.LineStart >= *cur.LineStart && *e.LineEnd <= *cur.LineEnd {
						activate(c)
						break
					}
				}
			}
		}
	}
	for i, e := range sorted {
		if !used[i] {
			order = append(order, e)
		}
	}
	return order
}

var (
	referencePattern = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	qualifierPattern = regexp.MustCompile(`\b([A-Z][A-Za-z0-9_$]*)\s*\.`)
)

// descriptorArity counts the parameters of a JVM method descriptor.
func descriptorArity(d string) int {
	n := 0
	for i := 1; i < len(d) && d[i] != ')'; i++ {
		for d[i] == '[' {
			i++
		}
		if d[i] == 'L' {
			for i < len(d) && d[i] != ';' {
				i++
			}
		}
		n++
	}
	return n
}

// callArity counts the arguments of the call whose '(' is at open, skipping
// nested brackets and string/char literals. It returns -1 for an unbalanced list.
func callArity(text string, open int) int {
	depth, n, empty := 0, 0, true
	for i := open; i < len(text); i++ {
		switch ch := text[i]; ch {
		case '"', '\'':
			for i++; i < len(text) && text[i] != ch; i++ {
				if text[i] == '\\' {
					i++
				}
			}
			empty = false
		case '(', '[', '{':
			if depth > 0 {
				empty = false
			}
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				if empty {
					return 0
				}
				return n + 1
			}
		case ',':
			if depth == 1 {
				n++
			}
		case ' ', '\t', '\n', '\r':
		default:
			empty = false
		}
	}
	return -1
}

// Method-budget bounds for a Hunt unit context. baseMethodBudget is the budget
// for a unit whose entry class fits it; it is unchanged from the historical
// flat cap, so narrow units keep their exact context. witnessReserve is the
// most slots the cross-class witness may hold. maxMethodBudget caps how far the
// budget may grow for a wide entry class so a very large class cannot fill the
// prompt on its own; the context byte guard is the ultimate limit regardless.
const (
	baseMethodBudget = 16
	witnessReserve   = 12
	maxMethodBudget  = 32

	// Context byte budgets. The base values are the historical limits; a unit
	// whose entry class fits baseMethodBudget keeps them exactly. The wide
	// values apply only when the method budget grows for a wide entry class,
	// because that unit's per-unit overhead (recon observations, the entry,
	// method and excerpt metadata, gaps) leaves little room for the deeper
	// method excerpts under the base limit. They stay well within the model's
	// input bound. Method excerpts stop at the soft limit, documentation and
	// test excerpts at the doc limit, and the ceiling is the hard maximum.
	baseMethodBytes  = 60 << 10
	baseDocBytes     = 62 << 10
	baseCeilingBytes = 64 << 10
	wideMethodBytes  = 120 << 10
	wideDocBytes     = 124 << 10
	wideCeilingBytes = 128 << 10
)

// Expansion covers the entry's class and classes nested in the same top-level
// class and source file, plus the methods on the Ariadne witness paths Recon
// recorded for the entry (to a property-effect call or a lower-trust source).
// Witness methods take precedence over the textual tail of the pool. The method
// budget is adaptive: a wide entry class may contribute more than the base
// budget so its deeper sink methods fit, bounded by maxMethodBudget and the
// context byte guard. Every method is read from the build-verified source
// index; nothing is queried.
func buildContext(ctx context.Context, s *state.Store, v *prepare.Verified, rc recon.Context, property recon.Property, architecture recon.Output, u state.CoverageSeed, p recon.UnitPayload) (Context, error) {
	c := Context{Schema: ContextSchema, Property: rc.Property, ParentContextSHA: p.ContextSHA, Unit: u, Entry: p.Entry, Repository: rc.Repository, AnalysisID: rc.AnalysisID, PreparedSHA: rc.PreparedSHA, PromptSHA: hash([]byte(promptFor(property))), Methods: []Method{}, Excerpts: []recon.Excerpt{}, Declarations: rc.Declarations, Recon: architecture, Gaps: append([]string{}, architecture.Gaps...)}
	// Negative-space leads (OW-11): keep only this entry's, as their own field.
	c.Recon.Leads = nil
	for _, l := range architecture.Leads {
		if l.EntryID == p.Entry.ID {
			c.Leads = append(c.Leads, Lead{Question: l.Question, Status: l.Status, Observation: l.Observation})
		}
	}
	c.Gaps = append(c.Gaps, "Hunt context expands a bounded number of methods (a base budget that grows with the entry class's own size, up to a hard ceiling and the context byte limit) from the exact entry class and classes nested in the same top-level class and source file, ordered by method and nested-class constructor names referenced in source starting from the entry (a textual heuristic, not a verified call graph; every overload and every nested class with a matching method name is included by name); other classes and runtime behavior remain unexamined", "source review and graph reachability do not establish caller authority or a reproduced security effect")
	artifacts := map[string]string{v.Run.Artifacts.App.Path: v.Run.Artifacts.App.SHA256}
	for _, a := range v.Run.Artifacts.Deps {
		artifacts[a.Path] = a.SHA256
	}
	// The pool is the entry's exact class plus classes nested in the same
	// top-level class and compiled from the same source file (Outer$Inner,
	// Outer$1). Nested classes hold callbacks and helpers that the entry
	// reaches through constructors and interface calls.
	top, _, _ := strings.Cut(p.Entry.Method.Class, "$")
	var entryPath string
	for _, e := range v.Index.Entries {
		if artifacts[e.Artifact] == p.Entry.ArtifactSHA && e.Class == p.Entry.Method.Class && e.ClassSHA256 == p.Entry.Method.ClassSHA256 && e.Path != nil {
			entryPath = *e.Path
			break
		}
	}
	entries := []sourceindex.Entry{}
	for _, e := range v.Index.Entries {
		if artifacts[e.Artifact] != p.Entry.ArtifactSHA {
			continue
		}
		same := e.Class == p.Entry.Method.Class && e.ClassSHA256 == p.Entry.Method.ClassSHA256
		nested := e.Class != p.Entry.Method.Class && (e.Class == top || strings.HasPrefix(e.Class, top+"$")) && entryPath != "" && e.Path != nil && *e.Path == entryPath
		if same || nested {
			entries = append(entries, e)
		}
	}
	files := map[string][]string{}
	body := func(e sourceindex.Entry) (string, bool) {
		if e.Binding != sourceindex.BindingBuildVerified || e.Path == nil || e.SourceSHA256 == nil || e.LineStart == nil || e.LineEnd == nil {
			return "", false
		}
		lines, ok := files[*e.Path]
		if !ok {
			raw, err := prepare.ReadFile(v.Work+"/src", *e.Path, 2<<20)
			if err == nil && hash(raw) == *e.SourceSHA256 && utf8.Valid(raw) {
				lines = strings.Split(string(raw), "\n")
			}
			files[*e.Path] = lines
		}
		if *e.LineStart < 1 || *e.LineEnd < *e.LineStart || *e.LineEnd > len(lines) {
			return "", false
		}
		return strings.Join(lines[*e.LineStart-1:*e.LineEnd], "\n"), true
	}
	entries = orderByReferences(entries, p.Entry.Method.Class, p.Entry.Method.Name, p.Entry.Method.Descriptor, body)
	witness, missing := witnessEntries(v, artifacts, p.Entry)
	if len(witness) > 0 {
		c.Gaps = append(c.Gaps, "Hunt context also includes methods on the Ariadne static call paths Recon recorded from this entry to one of the property's catalogued effect calls or to a declared lower-trust source call (entry.witness_paths); a path shows a possible call chain, not that data flows along it or that it runs")
	}
	if len(missing) > 0 {
		c.Gaps = append(c.Gaps, "witness path methods without build-verified application source are not shown: "+strings.Join(missing, ", "))
	}
	pool := []poolEntry{}
	// Reserve most of the method budget for the witness when it is wide: its
	// cross-class callee closure is where a sink or a delegated handler lives,
	// while the entry class often contributes near-identical API overloads. The
	// reservation only bites when the witness has more than this many methods;
	// a narrow witness still leaves the entry class its usual room.
	wReserve := min(len(witness), witnessReserve)
	// Adaptive method budget. A narrow entry class fits the base budget with
	// room for the witness reservation, so narrow units are unchanged. But a
	// wide entry class (a large scanner or validator selected as its own unit)
	// reaches its sink method and that method's helpers only several references
	// deep from the entry; a flat budget truncates the reference traversal
	// before them while the generous byte budget still has ample room. Grow the
	// budget with the entry class's own width so its deeper call-ordered methods
	// fit alongside the witness, up to a hard ceiling. The context byte guard
	// below stays the real backstop, and because the extra budget only extends
	// the same ordered pool, a wide unit's method set is a superset of what the
	// base budget alone would have selected.
	budget := min(max(baseMethodBudget, len(entries)+wReserve), maxMethodBudget)
	// A wide entry class also needs a larger byte budget: its fixed per-unit
	// overhead consumes most of the base limit and would truncate the method
	// excerpts long before the adaptive method budget is spent. Narrow units
	// keep the base limits, so their context is unchanged byte for byte.
	methodBytes, docBytes, ceilingBytes := baseMethodBytes, baseDocBytes, baseCeilingBytes
	if budget > baseMethodBudget {
		methodBytes, docBytes, ceilingBytes = wideMethodBytes, wideDocBytes, wideCeilingBytes
	}
	split := min(len(entries), budget-wReserve)
	for _, e := range entries[:split] {
		pool = append(pool, poolEntry{e, p.Entry.InstanceID})
	}
	pool = append(pool, witness...)
	for _, e := range entries[split:] {
		pool = append(pool, poolEntry{e, p.Entry.InstanceID})
	}
	seenMethods := map[string]bool{}
	for _, pe := range pool {
		e := pe.Entry
		if len(c.Methods) >= budget {
			c.Gaps = append(c.Gaps, "Hunt method limit reached")
			break
		}
		if e.Binding != sourceindex.BindingBuildVerified || e.Path == nil || e.SourceSHA256 == nil || e.LineStart == nil || e.LineEnd == nil {
			c.Gaps = append(c.Gaps, "unavailable exact source binding: "+e.Class+"#"+e.Name+e.Descriptor)
			continue
		}
		raw, err := prepare.ReadFile(v.Work+"/src", *e.Path, 2<<20)
		if err != nil {
			return c, err
		}
		if hash(raw) != *e.SourceSHA256 || !utf8.Valid(raw) {
			return c, fmt.Errorf("Hunt source changed or is not UTF-8")
		}
		lines := strings.Split(string(raw), "\n")
		// The method excerpt covers the complete method (plus a few lead lines
		// for its signature); it is never truncated to a fixed line count,
		// because a candidate's target method must be cited in full for a
		// stable root-cause anchor (see Validate), and a method truncated to a
		// line cap could never be a valid target. The context byte guard below
		// is the sole backstop: a method whose complete excerpt would overflow
		// the budget is rolled back whole, never admitted half.
		start, end := max(1, *e.LineStart-4), *e.LineEnd
		if end < start || end > len(lines) {
			return c, fmt.Errorf("invalid indexed method range")
		}
		m := sourceindex.Method{Class: e.Class, Name: e.Name, Descriptor: e.Descriptor, ClassSHA256: e.ClassSHA256}
		key, _ := json.Marshal([]string{pe.instance, methodKey(m), m.ClassSHA256})
		if seenMethods[hash(key)] {
			continue
		}
		seenMethods[hash(key)] = true
		method := Method{ID: hash(key), Method: m, InstanceID: pe.instance, Source: recon.Citation{Path: *e.Path, SHA: *e.SourceSHA256, Start: *e.LineStart, End: *e.LineEnd}}
		excerpt := recon.Excerpt{Kind: "method", Citation: recon.Citation{Path: *e.Path, SHA: *e.SourceSHA256, Start: start, End: end}, Text: strings.Join(lines[start-1:end], "\n")}
		c.Methods = append(c.Methods, method)
		c.Excerpts = append(c.Excerpts, excerpt)
		b, _ := json.Marshal(c)
		if len(b) > methodBytes {
			c.Methods = c.Methods[:len(c.Methods)-1]
			c.Excerpts = c.Excerpts[:len(c.Excerpts)-1]
			c.Gaps = append(c.Gaps, "Hunt context byte limit reached")
			break
		}
		if _, err := s.Put(ctx, raw, "text/x-java"); err != nil {
			return c, err
		}
	}
	for _, e := range rc.Excerpts {
		if e.Kind == "method" {
			continue
		}
		c.Excerpts = append(c.Excerpts, e)
		b, _ := json.Marshal(c)
		if len(b) > docBytes {
			c.Excerpts = c.Excerpts[:len(c.Excerpts)-1]
			c.Gaps = append(c.Gaps, "documentation/test excerpt context limit")
			break
		}
	}
	if len(c.Methods) == 0 {
		return c, fmt.Errorf("planned unit has no verified bounded source methods")
	}
	for i := range c.Excerpts {
		c.Excerpts[i].ID = fmt.Sprintf("e%d", i+1) // Hunt cites excerpts by this id
	}
	c.Identity = identity(c)
	b, _ := json.Marshal(c)
	if len(b) > ceilingBytes {
		return c, fmt.Errorf("Hunt context exceeds its byte ceiling (%d KiB)", ceilingBytes>>10)
	}
	return c, nil
}

// poolEntry is a source index entry offered to the Hunt context with the
// Ariadne instance it belongs to.
type poolEntry struct {
	sourceindex.Entry
	instance string
}

// witnessEntries maps the methods on the entry's witness paths, in path
// order and without the entry itself or repeats, to source index entries of
// the entry's artifact with the same class bytes. Methods without such an
// entry (library classes, unbound source) are returned by name in missing.
func witnessEntries(v *prepare.Verified, artifacts map[string]string, entry recon.Entry) (found []poolEntry, missing []string) {
	seen := map[string]bool{methodKey(entry.Method) + entry.Method.ClassSHA256: true}
	for _, path := range entry.Witness {
		for _, w := range path.Methods {
			key := methodKey(w.Method) + w.Method.ClassSHA256
			if seen[key] {
				continue
			}
			seen[key] = true
			ok := false
			for _, e := range v.Index.Entries {
				if artifacts[e.Artifact] == entry.ArtifactSHA && e.Class == w.Method.Class && e.ClassSHA256 == w.Method.ClassSHA256 && e.Name == w.Method.Name && e.Descriptor == w.Method.Descriptor {
					found = append(found, poolEntry{e, w.InstanceID})
					ok = true
					break
				}
			}
			if !ok {
				missing = append(missing, methodKey(w.Method))
			}
		}
	}
	return found, missing
}

func load(ctx context.Context, s *state.Store) (*state.Snapshot, Manifest, error) {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return nil, Manifest{}, err
	}
	var m Manifest
	err = decode(ctx, s, snap.Run.ManifestSHA, &m)
	if err == nil {
		if property, perr := m.property(); perr != nil {
			err = perr
		} else if m.Schema != RunSchema || m.PromptSHA != hash([]byte(promptFor(property))) {
			err = fmt.Errorf("Hunt protocol changed or wrong run")
		}
	}
	return snap, m, err
}
func taskByID(snap *state.Snapshot, id string) (state.Task, error) {
	for _, t := range snap.Tasks {
		if t.ID == id {
			return t, nil
		}
	}
	return state.Task{}, fmt.Errorf("missing task %s", id)
}
func completedRaw(ctx context.Context, s *state.Store, snap *state.Snapshot, t state.Task) ([]byte, error) {
	for _, a := range snap.Attempts {
		if a.TaskID == t.ID && a.Outcome == "completed" {
			raw, err := s.Get(ctx, a.ResultSHA)
			if err != nil {
				return nil, err
			}
			if t.Paid {
				var ex gateway.Execution
				if err := jsonx.Decode(raw, &ex, false); err != nil {
					return nil, err
				}
				if ex.Result == nil {
					return nil, fmt.Errorf("missing saved Hunt model result")
				}
				raw = []byte(ex.Result.Content)
			}
			return raw, nil
		}
	}
	return nil, fmt.Errorf("missing completed Hunt evidence")
}

// MaxWorkers is the maximum number of concurrent Hunt unit workers in a wave.
const MaxWorkers = 8

// PromotedReason is the coverage reason of a unit Recon deferred that an
// advisory promoted into a Hunt wave by naming its method.
const PromotedReason = "promoted from outside the Recon context: the advisory names this unit's method as code"

// promote marks the selected units Recon deferred as planned in this Hunt run's
// coverage, with PromotedReason; the parent Recon ledger is unchanged.
func promote(coverage []state.CoverageUnit, selected []string, outside map[string]bool) {
	want := map[string]bool{}
	for _, id := range selected {
		if outside[id] {
			want[id] = true
		}
	}
	for i := range coverage {
		if want[coverage[i].ID] && coverage[i].Status == "deferred" {
			coverage[i].Status, coverage[i].Reason = "planned", PromotedReason
		}
	}
}

// rankedCoverage returns the coverage with the selected units first, in
// selection order, then every other unit in its original order.
func rankedCoverage(coverage []state.CoverageUnit, selected []string) []state.CoverageUnit {
	at := map[string]int{}
	for i, u := range coverage {
		at[u.ID] = i
	}
	out := make([]state.CoverageUnit, 0, len(coverage))
	used := map[string]bool{}
	for _, id := range selected {
		if i, ok := at[id]; ok && !used[id] {
			out = append(out, coverage[i])
			used[id] = true
		}
	}
	for _, u := range coverage {
		if !used[u.ID] {
			out = append(out, u)
		}
	}
	return out
}

// Resume completes each Hunt/triage pair sequentially before admitting the next
// paid task. Completed model output is revalidated without another model request.
func Resume(ctx context.Context, dir string, provider llm.Provider, q ariadne.Querier) error {
	return ResumeWorkers(ctx, dir, provider, q, 1)
}

// ResumeWorkers executes unfinished Hunt/triage unit pairs with up to workers
// concurrent goroutines (0 or 1: sequential; max MaxWorkers). Budget admission,
// task leasing and settlement stay serialized in SQLite, while model calls and
// local triage run concurrently across independent units. If a worker hits
// state.ErrBudget while other workers have unsettled reservations in flight, it
// waits for them to settle before retrying or halting the wave.
func ResumeWorkers(ctx context.Context, dir string, provider llm.Provider, q ariadne.Querier, workers int) error {
	if workers == 0 {
		workers = 1
	}
	if workers < 1 || workers > MaxWorkers {
		return fmt.Errorf("hunt workers %d must be in 1..%d", workers, MaxWorkers)
	}
	s, err := state.Open(ctx, dir)
	if err != nil {
		return err
	}
	defer s.Close()
	snap, m, err := load(ctx, s)
	if err != nil {
		return err
	}
	if snap.Run.Status == "completed" {
		return nil
	}
	property, err := m.property()
	if err != nil {
		return err
	}
	if q == nil && m.Binary != "" {
		q = &ariadne.CLI{Binary: m.Binary, Bundle: filepath.Join(m.Work, "bundle"), Evidence: ariadne.Recorder{Root: filepath.Join(dir, "ariadne-invocations")}}
	}
	coverage, err := taskByID(snap, "coverage")
	if err != nil {
		return err
	}
	if coverage.Status != "completed" {
		claim, err := s.Claim(ctx, snap.Run.ID, "coverage", "hunt-import-"+rand.Text(), time.Minute)
		if err != nil {
			return err
		}
		var seeds []state.CoverageSeed
		if err := decode(ctx, s, m.SeedsSHA, &seeds); err != nil {
			return err
		}
		if err := s.CommitCoverage(ctx, *claim, m.SeedsSHA, seeds); err != nil {
			return err
		}
	}
	if len(m.Jobs) == 0 {
		return nil
	}
	if workers == 1 || len(m.Jobs) == 1 {
		for _, job := range m.Jobs {
			if err := runJob(ctx, s, snap.Run.ID, m, property, job, provider, q); err != nil {
				return err
			}
		}
		return nil
	}

	var (
		mu         sync.Mutex
		cond       = sync.NewCond(&mu)
		inFlight   int
		settledSeq uint64
		stopErr    error
	)
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			mu.Lock()
			cond.Broadcast()
			mu.Unlock()
		case <-doneWatch:
		}
	}()

	jobs := make(chan Job, len(m.Jobs))
	for _, job := range m.Jobs {
		jobs <- job
	}
	close(jobs)

	pool := min(workers, len(m.Jobs))
	var wg sync.WaitGroup
	for range pool {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				mu.Lock()
				if stopErr != nil || ctx.Err() != nil {
					mu.Unlock()
					return
				}
				inFlight++
				mu.Unlock()

				for {
					err := runJob(ctx, s, snap.Run.ID, m, property, job, provider, q)
					if err == nil {
						mu.Lock()
						inFlight--
						settledSeq++
						cond.Broadcast()
						mu.Unlock()
						break
					}
					if errors.Is(err, state.ErrBudget) {
						mu.Lock()
						inFlight--
						if stopErr != nil || ctx.Err() != nil {
							cond.Broadcast()
							mu.Unlock()
							return
						}
						if inFlight == 0 {
							stopErr = err
							cond.Broadcast()
							mu.Unlock()
							return
						}
						seq := settledSeq
						for stopErr == nil && ctx.Err() == nil && settledSeq == seq && inFlight > 0 {
							cond.Wait()
						}
						if stopErr != nil || ctx.Err() != nil {
							mu.Unlock()
							return
						}
						inFlight++
						mu.Unlock()
						continue
					}
					mu.Lock()
					inFlight--
					if stopErr == nil {
						stopErr = err
					}
					cond.Broadcast()
					mu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	if stopErr != nil {
		return stopErr
	}
	return ctx.Err()
}

func runJob(ctx context.Context, s *state.Store, runID string, m Manifest, property recon.Property, job Job, provider llm.Provider, q ariadne.Querier) error {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return err
	}
	ht, err := taskByID(snap, job.TaskID)
	if err != nil {
		return err
	}
	tt, err := taskByID(snap, job.TriageID)
	if err != nil {
		return err
	}
	if tt.Status == "completed" {
		return nil
	}
	if tt.Status == "failed" {
		return fmt.Errorf("Hunt triage failed; inspect immutable diagnostics")
	}
	var c Context
	if err := decode(ctx, s, job.ContextSHA, &c); err != nil {
		return err
	}
	if c.Identity != identity(c) {
		return fmt.Errorf("saved Hunt context mismatch")
	}
	if ht.Status == "failed" {
		return blockFailedUnit(ctx, s, job, c)
	}
	var raw []byte
	if ht.Status == "completed" {
		raw, err = completedRaw(ctx, s, snap, ht)
	} else if ht.Paid {
		if provider == nil {
			return fmt.Errorf("unfinished paid Hunt needs a model provider")
		}
		r, e := gateway.Execute(ctx, s, ht.ID, provider, func(content string) error { _, err := parseOutput([]byte(content), c, property); return err })
		err = e
		if err == nil {
			raw = []byte(r.Content)
		}
	} else {
		claim, e := s.Claim(ctx, runID, ht.ID, "hunt-local-"+rand.Text(), time.Minute)
		if e != nil {
			return e
		}
		raw, err = s.Get(ctx, ht.InputSHA)
		if err != nil {
			return err
		}
		_, err = parseOutput(raw, c, property)
		if err != nil {
			if e := s.Finish(ctx, *claim, "failed", ht.InputSHA, err.Error()); e != nil {
				return e
			}
		} else {
			err = s.Finish(ctx, *claim, "completed", ht.InputSHA, "")
		}
	}
	if err != nil {
		// A Hunt task that ended terminally failed (non-retryable model
		// output, exhausted attempts, invalid recorded output) blocks only its
		// own unit; budget halts, interruptions and store errors still stop
		// the wave so that it can be resumed.
		if failed, e := taskFailed(ctx, s, ht.ID); e != nil {
			return e
		} else if !failed {
			return err
		}
		return blockFailedUnit(ctx, s, job, c)
	}
	output, err := parseOutput(raw, c, property)
	if err != nil {
		return err
	}
	claim, err := s.Claim(ctx, runID, tt.ID, "hunt-triage-"+rand.Text(), 5*time.Minute)
	if err != nil {
		return err
	}
	return triage(ctx, s, *claim, m, job, c, output, q)
}

// FailedUnit is the payload recorded for a planned unit whose Hunt task ended
// terminally failed. It carries no semantic conclusion about the unit.
type FailedUnit struct {
	Schema     string          `json:"schema_version"`
	UnitID     string          `json:"unit_id"`
	TaskID     string          `json:"task_id"`
	ContextSHA string          `json:"context_sha256"`
	Attempts   []state.Attempt `json:"attempts"`
}

func taskFailed(ctx context.Context, s *state.Store, id string) (bool, error) {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return false, err
	}
	t, err := taskByID(snap, id)
	if err != nil {
		return false, err
	}
	return t.Status == "failed", nil
}

// blockFailedUnit records a blocked coverage event for a unit whose Hunt task
// failed and completes its triage task, so the rest of the wave can continue.
func blockFailedUnit(ctx context.Context, s *state.Store, job Job, c Context) error {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return err
	}
	f := FailedUnit{Schema: "tekmerion-hunt-failed-unit-1", UnitID: c.Unit.ID, TaskID: job.TaskID, ContextSHA: job.ContextSHA, Attempts: []state.Attempt{}}
	last := ""
	for _, a := range snap.Attempts {
		if a.TaskID == job.TaskID {
			f.Attempts = append(f.Attempts, a)
			if a.Diagnostic != "" {
				last = a.Diagnostic
			}
		}
	}
	if last == "" {
		last = "no diagnostic recorded"
	}
	payload, err := put(ctx, s, f)
	if err != nil {
		return err
	}
	reason := fmt.Sprintf("Hunt task %s failed after %d attempt(s): %s; no semantic review was recorded for this unit", job.TaskID, len(f.Attempts), last)
	commit := state.HuntCommit{Candidates: []state.Candidate{}, Occurrences: []state.CandidateOccurrence{}, Event: state.CoverageEvent{UnitID: c.Unit.ID, TaskID: job.TriageID, Status: "blocked", Reason: reason, PayloadSHA: payload}}
	resultSHA, err := put(ctx, s, Projection{Schema: "tekmerion-hunt-projection-1", ContextSHA: job.ContextSHA, OutputSHA: payload, Commit: commit})
	if err != nil {
		return err
	}
	claim, err := s.Claim(ctx, snap.Run.ID, job.TriageID, "hunt-blocked-"+rand.Text(), time.Minute)
	if err != nil {
		return err
	}
	return s.CommitHunt(ctx, *claim, resultSHA, commit)
}
