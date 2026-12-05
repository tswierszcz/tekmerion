package hunt

import (
	"bufio"
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
)

// Intake is the confirmation stage of a CVE intake (tekmerion intake): the
// corrective patch selects the planned Recon units whose entry or witness-path
// source contains a line the patch changes. The patch is advisory material:
// it steers which units are investigated, never what Hunt may claim.
type Intake struct {
	CVE                 string
	Goal                string
	Property            string // as given to intake; empty means any
	PackageSHA          string
	PatchSHA            string
	PreparedSHA         string // TM1 build intake inspected; must be this run's
	Correspondence      string
	CorrespondenceScope string
	Gaps                []string
	Patch               []byte
}

// IntakeProvenance records how an intake selected this run's units.
type IntakeProvenance struct {
	CVE                 string       `json:"cve"`
	Goal                string       `json:"goal"`
	Stage               string       `json:"stage"`
	PackageSHA          string       `json:"cve_package_sha256"`
	PatchSHA            string       `json:"patch_sha256"`
	Correspondence      string       `json:"correspondence"`
	CorrespondenceScope string       `json:"correspondence_scope"`
	ChangedLines        []PatchLines `json:"changed_lines"`
	Selected            []string     `json:"selected_unit_ids"`
	Unreached           []PatchLines `json:"unreached,omitempty"`
	Gaps                []string     `json:"gaps"`
}

// PatchLines is a set of pre-fix source lines of one file, as ranges.
type PatchLines struct {
	Path   string   `json:"path"`
	Ranges [][2]int `json:"ranges"`
}

// PatchChangedLines reads a unified diff (git format-patch, git diff or plain
// diff -u) and returns, per changed Java file, the pre-fix lines the patch
// removes or replaces, plus the two lines around each pure insertion. Line
// numbers are those of the original (vulnerable) file, which is what the
// prepared build and Recon spans describe. New and non-Java files are skipped.
func PatchChangedLines(patch []byte) ([]PatchLines, error) {
	byFile := map[string]map[int]bool{}
	var file string
	var old, oldLeft, newLeft int
	inHunk := false
	// removed is true inside a change block that already removed a line, so
	// its added lines replace it rather than being a pure insertion.
	removed := false
	sc := bufio.NewScanner(bytes.NewReader(patch))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if inHunk && (oldLeft > 0 || newLeft > 0) {
			switch {
			case strings.HasPrefix(line, " ") || line == "":
				old++
				oldLeft--
				newLeft--
				removed = false
			case strings.HasPrefix(line, "-"):
				if file != "" {
					byFile[file][old] = true
				}
				old++
				oldLeft--
				removed = true
			case strings.HasPrefix(line, "+"):
				if file != "" && !removed {
					if old > 1 {
						byFile[file][old-1] = true
					}
					byFile[file][old] = true
				}
				newLeft--
			case strings.HasPrefix(line, `\`):
			default:
				return nil, fmt.Errorf("malformed hunk line %q", line)
			}
			continue
		}
		inHunk = false
		switch {
		case strings.HasPrefix(line, "--- "):
			file = patchPath(strings.TrimPrefix(line, "--- "))
			if file != "" && strings.HasSuffix(file, ".java") {
				if byFile[file] == nil {
					byFile[file] = map[int]bool{}
				}
			} else {
				file = ""
			}
		case strings.HasPrefix(line, "@@ "):
			o, ol, nl, err := parseHunkHeader(line)
			if err != nil {
				return nil, err
			}
			old, oldLeft, newLeft, inHunk, removed = o, ol, nl, true, false
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if inHunk && (oldLeft > 0 || newLeft > 0) {
		return nil, fmt.Errorf("truncated hunk in patch")
	}
	var out []PatchLines
	for path, lines := range byFile {
		if len(lines) == 0 {
			continue
		}
		nums := make([]int, 0, len(lines))
		for n := range lines {
			nums = append(nums, n)
		}
		out = append(out, PatchLines{Path: path, Ranges: toRanges(nums)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if len(out) == 0 {
		return nil, fmt.Errorf("patch changes no existing Java source line")
	}
	return out, nil
}

// patchPath strips the a/ prefix and any tab-separated timestamp from a
// "--- " header; /dev/null (a new file) has no pre-fix lines.
func patchPath(s string) string {
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "/dev/null" {
		return ""
	}
	return strings.TrimPrefix(s, "a/")
}

func parseHunkHeader(line string) (old, oldLen, newLen int, err error) {
	f := strings.Fields(line)
	if len(f) < 3 || !strings.HasPrefix(f[1], "-") || !strings.HasPrefix(f[2], "+") {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q", line)
	}
	parse := func(s string) (int, int, error) {
		start, n, found := strings.Cut(s[1:], ",")
		a, err := strconv.Atoi(start)
		if err != nil {
			return 0, 0, err
		}
		l := 1
		if found {
			if l, err = strconv.Atoi(n); err != nil {
				return 0, 0, err
			}
		}
		return a, l, nil
	}
	o, ol, err := parse(f[1])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q", line)
	}
	_, nl, err := parse(f[2])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q", line)
	}
	if ol == 0 {
		// A pure insertion: -N,0 names the line after which it goes.
		o++
	}
	return o, ol, nl, nil
}

func toRanges(nums []int) [][2]int {
	sort.Ints(nums)
	var r [][2]int
	for _, n := range nums {
		if n < 1 {
			continue
		}
		if len(r) > 0 && r[len(r)-1][1]+1 >= n {
			r[len(r)-1][1] = n
			continue
		}
		r = append(r, [2]int{n, n})
	}
	return r
}

// selectIntake matches the patch's changed lines to planned unit spans.
func selectIntake(in *Intake, property recon.Property, spans []sast.UnitSpan) ([]string, IntakeProvenance, error) {
	if in.Property != "" {
		p, err := recon.SelectProperty(in.Property)
		if err != nil {
			return nil, IntakeProvenance{}, fmt.Errorf("intake property: %w", err)
		}
		if p.ID != property.ID {
			return nil, IntakeProvenance{}, fmt.Errorf("intake is for property %s, but the Recon run is for %s", p.ID, property.ID)
		}
	}
	if in.Patch == nil {
		return nil, IntakeProvenance{}, fmt.Errorf("intake %s has no patch_file: patch-guided unit selection needs the corrective patch", in.CVE)
	}
	changed, err := PatchChangedLines(in.Patch)
	if err != nil {
		return nil, IntakeProvenance{}, err
	}
	var findings []sast.Finding
	for _, pl := range changed {
		for _, r := range pl.Ranges {
			for n := r[0]; n <= r[1]; n++ {
				findings = append(findings, sast.Finding{Tool: "intake", RuleID: in.CVE, Sink: sast.Loc{Path: pl.Path, Line: n}})
			}
		}
	}
	sel := sast.SelectUnits(findings, spans)
	unreached := map[string][]int{}
	for _, f := range sel.Unreached {
		unreached[f.Sink.Path] = append(unreached[f.Sink.Path], f.Sink.Line)
	}
	prov := IntakeProvenance{
		CVE: in.CVE, Goal: in.Goal, Stage: "confirmation",
		PackageSHA: in.PackageSHA, PatchSHA: in.PatchSHA,
		Correspondence: in.Correspondence, CorrespondenceScope: in.CorrespondenceScope,
		ChangedLines: changed, Selected: sel.Units, Gaps: append([]string{}, in.Gaps...),
	}
	if prov.Selected == nil {
		prov.Selected = []string{}
	}
	paths := make([]string, 0, len(unreached))
	for p := range unreached {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		prov.Unreached = append(prov.Unreached, PatchLines{Path: p, Ranges: toRanges(unreached[p])})
	}
	if len(prov.Unreached) > 0 {
		prov.Gaps = append(prov.Gaps, "some patched lines lie on no planned unit's entry or witness path; the fix may guard code this Recon graph does not reach from a public entry, which is a coverage boundary, not evidence of safety")
	}
	return sel.Units, prov, nil
}
