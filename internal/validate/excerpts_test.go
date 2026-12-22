package validate

import (
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
)

func TestWithoutContainedExcerpts(t *testing.T) {
	ex := func(path, sha string, start, end int) recon.Excerpt {
		return recon.Excerpt{Kind: "method", Citation: recon.Citation{Path: path, SHA: sha, Start: start, End: end}}
	}
	in := []recon.Excerpt{
		ex("A.java", "sha256:a", 105, 109),   // inside the whole class
		ex("A.java", "sha256:a", 89, 1145),   // whole class
		ex("A.java", "sha256:a", 200, 493),   // inside
		ex("A.java", "sha256:b", 100, 110),   // other digest: kept
		ex("B.java", "sha256:a", 105, 109),   // other file: kept
		ex("A.java", "sha256:a", 1140, 1150), // overlaps the end only: kept
		ex("C.java", "sha256:c", 1, 10),
		ex("C.java", "sha256:c", 1, 10), // equal range: the later one goes
	}
	got := withoutContainedExcerpts(in)
	want := []recon.Excerpt{in[1], in[3], in[4], in[5], in[6]}
	if len(got) != len(want) {
		t.Fatalf("got %d excerpts, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Citation != want[i].Citation {
			t.Fatalf("excerpt %d = %+v, want %+v", i, got[i].Citation, want[i].Citation)
		}
	}
	// Every line a dropped excerpt supplied is still supplied.
	c := Context{Excerpts: got}
	for _, e := range in {
		if err := cited(e.Citation, c); err != nil {
			t.Fatalf("citation %+v lost its coverage: %v", e.Citation, err)
		}
	}
}
