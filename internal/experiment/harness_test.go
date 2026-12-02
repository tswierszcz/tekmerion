package experiment

import (
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

func idx(entries ...[3]string) *sourceindex.Index {
	ix := &sourceindex.Index{SchemaVersion: sourceindex.Schema}
	for _, e := range entries {
		ix.Entries = append(ix.Entries, sourceindex.Entry{Class: e[0], Name: e[1], Descriptor: e[2], Binding: sourceindex.BindingBuildVerified})
	}
	return ix
}

func ival(i int) *int { return &i }

func strval(s string) *string { return &s }

// TestRenderCommandExecution mirrors the plexus-utils hand-written harness:
// new Commandline(); setWorkingDirectory($dest); setExecutable("echo");
// createArg().setValue($arg0); execute().waitFor().
func TestRenderCommandExecution(t *testing.T) {
	index := idx(
		[3]string{"org.codehaus.plexus.util.cli.Commandline", "<init>", "()V"},
		[3]string{"org.codehaus.plexus.util.cli.Commandline", "execute", "()Ljava/lang/Process;"},
	)
	tmpl := Template{
		Input: "string",
		Setup: Setup{
			Class: "org.codehaus.plexus.util.cli.Commandline",
			Calls: []SetupCall{
				{Method: "setWorkingDirectory", Args: []Value{{Ref: "dest"}}},
				{Method: "setExecutable", Args: []Value{{String: strval("echo")}}},
				{Method: "createArg", Then: []Step{{Method: "setValue", Args: []Value{{Arg: ival(0)}}}}},
			},
		},
		Call: Call{Method: "execute", Then: []Step{{Method: "waitFor"}}},
	}
	src, invoked, err := tmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if invoked != "org.codehaus.plexus.util.cli.Commandline#execute()Ljava/lang/Process;" {
		t.Fatalf("invoked = %q", invoked)
	}
	for _, want := range []string{
		"org.codehaus.plexus.util.cli.Commandline obj = new org.codehaus.plexus.util.cli.Commandline();",
		"obj.setWorkingDirectory(dest);",
		"obj.setExecutable(\"echo\");",
		"obj.createArg().setValue(a[1]);",
		"obj.execute().waitFor();",
		"class GeneratedHarness",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("rendered harness missing %q:\n%s", want, src)
		}
	}
	if strings.Contains(src, "input") {
		t.Error("string input must not materialise an input variable")
	}
}

// TestRenderArchiveFile mirrors the plexus-archiver harness: an archive-file
// input, a logger via new/field, setDestDirectory($dest), extract().
func TestRenderArchiveFile(t *testing.T) {
	index := idx(
		[3]string{"org.codehaus.plexus.archiver.zip.ZipUnArchiver", "<init>", "(Ljava/io/File;)V"},
		[3]string{"org.codehaus.plexus.archiver.zip.ZipUnArchiver", "extract", "()V"},
	)
	logger := Value{New: &New{Class: "org.codehaus.plexus.logging.console.ConsoleLogger", Args: []Value{{Field: "org.codehaus.plexus.logging.Logger#LEVEL_ERROR"}, {String: strval("harness")}}}}
	tmpl := Template{
		Input: "archive-file",
		Setup: Setup{
			Class: "org.codehaus.plexus.archiver.zip.ZipUnArchiver",
			Args:  []Value{{Ref: "input"}},
			Calls: []SetupCall{
				{Method: "enableLogging", Args: []Value{logger}},
				{Method: "setDestDirectory", Args: []Value{{Ref: "dest"}}},
			},
		},
		Call: Call{Method: "extract"},
	}
	src, invoked, err := tmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if invoked != "org.codehaus.plexus.archiver.zip.ZipUnArchiver#extract()V" {
		t.Fatalf("invoked = %q", invoked)
	}
	for _, want := range []string{
		"java.io.File input = new java.io.File(dest, \"input.zip\");",
		"zos.putNextEntry(new java.util.zip.ZipEntry(a[1]));",
		"new org.codehaus.plexus.archiver.zip.ZipUnArchiver(input)",
		"obj.enableLogging(new org.codehaus.plexus.logging.console.ConsoleLogger(org.codehaus.plexus.logging.Logger.LEVEL_ERROR, \"harness\"));",
		"obj.setDestDirectory(dest);",
		"obj.extract();",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("rendered harness missing %q:\n%s", want, src)
		}
	}
}

func TestRenderIdentityMapper(t *testing.T) {
	index := idx(
		[3]string{"org.zeroturnaround.zip.ZipUtil", "unpack", "(Ljava/io/InputStream;Ljava/io/File;Lorg/zeroturnaround/zip/NameMapper;)V"},
	)
	tmpl := Template{
		Input: "archive-bytes",
		Setup: Setup{Class: "org.zeroturnaround.zip.ZipUtil"},
		Call:  Call{Method: "unpack"},
	}
	// ZipUtil.unpack is static; the template still constructs ZipUtil (harmless
	// for the structure test) — assert only the identity mapper rendering.
	tmpl.Call.Args = []Value{{Ref: "input"}, {Ref: "dest"}, {Identity: "org.zeroturnaround.zip.NameMapper#map"}}
	src, _, err := tmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "new org.zeroturnaround.zip.NameMapper() { public String map(String n) { return n; } }") {
		t.Errorf("identity mapper not rendered:\n%s", src)
	}
	if !strings.Contains(src, "java.io.InputStream input = new java.io.ByteArrayInputStream(baos.toByteArray());") {
		t.Error("archive-bytes must materialise an InputStream input")
	}
}

func TestRenderRejections(t *testing.T) {
	base := idx(
		[3]string{"a.C", "run", "()V"},
		[3]string{"a.C", "go", "()V"},
		[3]string{"a.C", "go", "(I)V"},
	)
	cases := map[string]Template{
		"bad input":                 {Input: "raw", Setup: Setup{Class: "a.C"}, Call: Call{Method: "run"}},
		"class not in idx":          {Input: "string", Setup: Setup{Class: "a.Missing"}, Call: Call{Method: "run"}},
		"method not in idx":         {Input: "string", Setup: Setup{Class: "a.C"}, Call: Call{Method: "nope"}},
		"overload needs descriptor": {Input: "string", Setup: Setup{Class: "a.C"}, Call: Call{Method: "go"}},
		"input ref on string input": {Input: "string", Setup: Setup{Class: "a.C"}, Call: Call{Method: "run", Args: []Value{{Ref: "input"}}}},
	}
	for name, tmpl := range cases {
		if _, _, err := tmpl.Render(base); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The descriptor disambiguates the overload.
	if _, inv, err := (Template{Input: "string", Setup: Setup{Class: "a.C"}, Call: Call{Method: "go", Descriptor: "(I)V"}}).Render(base); err != nil || !strings.HasSuffix(inv, "#go(I)V") {
		t.Errorf("descriptor overload: %v %q", err, inv)
	}
}

func TestValueExclusivity(t *testing.T) {
	two := Value{Ref: "dest", Null: true}
	if err := two.validate(); err == nil {
		t.Error("two fields accepted")
	}
	if err := (Value{}).validate(); err == nil {
		t.Error("empty token accepted")
	}
}
