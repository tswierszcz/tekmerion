package hunt

import (
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

// TestCandidateSourceFollowsRootCause: one defect in a shared superclass,
// reported from two units in different entry classes, gets one source
// identity; a different root-cause file gets another.
func TestCandidateSourceFollowsRootCause(t *testing.T) {
	target := Method{ID: "m-extract", Method: sourceindex.Method{Class: "a.AbstractUnArchiver", Name: "extractFile", ClassSHA256: "sha256:base"}}
	ctx := func(unitSource string) Context {
		return Context{PreparedSHA: "sha256:prep", AnalysisID: "sha256:an", Unit: state.CoverageSeed{SourceIdentity: unitSource}, Methods: []Method{target}}
	}
	v := Candidate{TargetID: "m-extract", RootCause: recon.Citation{Path: "a/AbstractUnArchiver.java", SHA: "sha256:file"}}
	tar, zip := candidateSource(ctx("sha256:tar"), v), candidateSource(ctx("sha256:zip"), v)
	if tar != zip {
		t.Fatalf("same root cause, different identities: %s %s", tar, zip)
	}
	other := v
	other.RootCause.SHA = "sha256:other"
	if candidateSource(ctx("sha256:tar"), other) == tar {
		t.Fatal("different root-cause file shares an identity")
	}
}
