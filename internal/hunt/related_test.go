package hunt

import (
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

func relatedContext(bodies ...[2]string) Context {
	c := Context{}
	for _, b := range bodies {
		c.Methods = append(c.Methods, Method{Method: sourceindex.Method{Class: "a.C", Name: b[0], Descriptor: "()V"}})
		c.Excerpts = append(c.Excerpts, recon.Excerpt{Kind: "method", Text: b[1]})
	}
	// A non-method excerpt after the methods must not shift the alignment.
	c.Excerpts = append(c.Excerpts, recon.Excerpt{Kind: "doc", Text: "extractFile( x )"})
	return c
}

// TestCallSiteOf models plexus-archiver 3.5: AbstractZipUnArchiver#execute is
// anchored at `extractFileIfIncluded(...)`, whose body calls extractFile,
// where the zip slip is.
func TestCallSiteOf(t *testing.T) {
	c := relatedContext(
		[2]string{"execute", "void execute() { extractFileIfIncluded( getSourceFile(), dir, in, name ); }"},
		[2]string{"extractFileIfIncluded", "void extractFileIfIncluded(...) { if (isSelected(name)) { extractFile( src, dir, in, name ); } }"},
		[2]string{"extractFile", "void extractFile(...) { final File f = FileUtils.resolveFile( dir, entryName ); }"},
	)
	sink := sourceindex.Method{Class: "a.C", Name: "extractFile", Descriptor: "()V"}
	anchor := "extractFileIfIncluded( getSourceFile(), outputDirectory, in,"
	if !CallSiteOf(c, anchor, sink) {
		t.Fatal("call site not recognised")
	}
	// The sink's own anchor does not reach the caller.
	if CallSiteOf(c, "FileUtils.resolveFile( dir, entryName )", sourceindex.Method{Class: "a.C", Name: "execute", Descriptor: "()V"}) {
		t.Fatal("sink anchor treated as a call site of its caller")
	}
	// A target outside the context is never reached.
	if CallSiteOf(c, anchor, sourceindex.Method{Class: "b.Other", Name: "extractFile", Descriptor: "()V"}) {
		t.Fatal("target outside context matched by name")
	}
	// The chase is bounded.
	long := relatedContext(
		[2]string{"m0", "m1();"}, [2]string{"m1", "m2();"}, [2]string{"m2", "m3();"}, [2]string{"m3", "m4();"}, [2]string{"m4", "sink();"}, [2]string{"sink", "write();"},
	)
	if CallSiteOf(long, "m1();", sourceindex.Method{Class: "a.C", Name: "sink", Descriptor: "()V"}) {
		t.Fatal("unbounded call chase")
	}
}

func TestSameDefectClass(t *testing.T) {
	a := `["repo","a.C#execute()V","A.java","extractFileIfIncluded(","caller-controlled-input=>filesystem-scope","file-confinement-1","missing-containment"]`
	b := `["repo","a.B#extractFile()V","B.java","resolveFile(","caller-controlled-input=>filesystem-scope","file-confinement-1","missing-containment"]`
	c := `["repo","a.B#extractFile()V","B.java","resolveFile(","caller-controlled-input=>filesystem-scope","file-confinement-1","symlink-follow"]`
	if !SameDefectClass(a, b) || SameDefectClass(a, c) || SameDefectClass(a, "not json") {
		t.Fatal("defect class comparison")
	}
}
