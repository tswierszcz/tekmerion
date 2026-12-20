package harness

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

func TestRenderStaticFactoryAndOracleModes(t *testing.T) {
	index := idx(
		[3]string{"org.zeroturnaround.zip.ZipUtil", "unpack", "(Ljava/io/InputStream;Ljava/io/File;Lorg/zeroturnaround/zip/NameMapper;)V"},
		[3]string{"example.Reader", "create", "()Lexample/Reader;"},
		[3]string{"example.Reader", "read", "(Ljava/io/File;Ljava/lang/String;)[B"},
		[3]string{"example.Xml", "parse", "(Ljava/io/InputStream;)Ljava/lang/String;"},
		[3]string{"example.Ser", "load", "(Ljava/io/InputStream;)Ljava/lang/Object;"},
		[3]string{"example.Expr", "eval", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/Object;"},
	)

	// Static call: no `new ZipUtil()`.
	staticTmpl := Template{
		Input: "archive-bytes",
		Setup: Setup{Class: "org.zeroturnaround.zip.ZipUtil", Static: true},
		Call:  Call{Method: "unpack", Args: []Value{{Ref: "input"}, {Ref: "dest"}, {Identity: "org.zeroturnaround.zip.NameMapper#map"}}},
	}
	src, _, err := staticTmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, "new org.zeroturnaround.zip.ZipUtil") {
		t.Fatalf("static call constructed target class:\n%s", src)
	}
	if !strings.Contains(src, "org.zeroturnaround.zip.ZipUtil.unpack(input, dest,") {
		t.Fatalf("static call not rendered:\n%s", src)
	}

	// Factory + print_result (O2 canary-disclosure) + raw-file.
	factoryTmpl := Template{
		Input: "raw-file",
		Setup: Setup{Class: "example.Reader", Factory: "create"},
		Call:  Call{Method: "read", Args: []Value{{Ref: "input"}, {Arg: ival(0)}}, PrintResult: true},
	}
	src, _, err = factoryTmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`java.io.File input = new java.io.File(dest, "input.dat");`,
		"var obj = example.Reader.create();",
		"Object _res = obj.read(input, a[1]);",
		"if (_res instanceof byte[])",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("factory/O2 harness missing %q:\n%s", want, src)
		}
	}

	// raw-bytes + static + print_result (XXE with O2).
	xmlTmpl := Template{
		Input: "raw-bytes",
		Setup: Setup{Class: "example.Xml", Static: true},
		Call:  Call{Method: "parse", Args: []Value{{Ref: "input"}}, PrintResult: true},
	}
	src, _, err = xmlTmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "new java.io.ByteArrayInputStream(a[1].getBytes(java.nio.charset.StandardCharsets.UTF_8))") {
		t.Fatalf("raw-bytes not rendered:\n%s", src)
	}

	// base64-bytes + sentinel-bytes (O4 unsafe-deserialization).
	b64Tmpl := Template{
		Input: "base64-bytes",
		Setup: Setup{Class: "example.Ser", Static: true},
		Call:  Call{Method: "load", Args: []Value{{Ref: "input"}}},
	}
	src, _, err = b64Tmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "java.util.Base64.getDecoder().decode(a[1])") {
		t.Fatalf("base64-bytes not rendered:\n%s", src)
	}

	sentTmpl := Template{
		Input: "sentinel-bytes",
		Setup: Setup{Class: "example.Ser", Static: true},
		Call:  Call{Method: "load", Args: []Value{{Ref: "input"}}},
	}
	src, _, err = sentTmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "new tekmerion.sentinel.EvaluationSentinel(a[a.length - 1])") {
		t.Fatalf("sentinel-bytes not rendered:\n%s", src)
	}

	// nonce ref (O4 expression evaluation).
	nonceTmpl := Template{
		Input: "string",
		Setup: Setup{Class: "example.Expr", Static: true},
		Call:  Call{Method: "eval", Args: []Value{{Arg: ival(0)}, {Ref: "nonce"}}, PrintResult: true},
	}
	src, _, err = nonceTmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "example.Expr.eval(a[1], a[a.length - 1])") {
		t.Fatalf("nonce ref not rendered:\n%s", src)
	}

	// Rejections for invalid combinations.
	for name, bad := range map[string]Template{
		"static with args":    {Input: "string", Setup: Setup{Class: "example.Ser", Static: true, Args: []Value{{Null: true}}}, Call: Call{Method: "load"}},
		"static with calls":   {Input: "string", Setup: Setup{Class: "example.Ser", Static: true, Calls: []SetupCall{{Method: "x"}}}, Call: Call{Method: "load"}},
		"static with factory": {Input: "string", Setup: Setup{Class: "example.Reader", Static: true, Factory: "create"}, Call: Call{Method: "read"}},
		"missing factory":     {Input: "string", Setup: Setup{Class: "example.Reader", Factory: "nope"}, Call: Call{Method: "read"}},
		"print void":          {Input: "archive-bytes", Setup: Setup{Class: "org.zeroturnaround.zip.ZipUtil", Static: true}, Call: Call{Method: "unpack", PrintResult: true}},
	} {
		if _, _, err := bad.Render(index); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestTemplateRefersTo(t *testing.T) {
	tmpl := Template{Input: "string", Setup: Setup{Class: "fx.A", Calls: []SetupCall{{Method: "configure", Args: []Value{{New: &New{Class: "fx.B", Args: []Value{{Ref: "nonce"}}}}}}}}, Call: Call{Method: "run"}}
	if !tmpl.RefersTo("nonce") {
		t.Fatal("nested nonce in a setup support object not found")
	}
	if tmpl.RefersTo("dest") {
		t.Fatal("dest reported but never referenced")
	}
	tmpl = Template{Input: "string", Setup: Setup{Class: "fx.A", Static: true}, Call: Call{Method: "run", Then: []Step{{Method: "with", Args: []Value{{Ref: "dest"}}}}}}
	if !tmpl.RefersTo("dest") || tmpl.RefersTo("nonce") {
		t.Fatal("then-step reference misreported")
	}
}

func TestRenderScaledIntValue(t *testing.T) {
	base := int64(250000)
	v := Value{ScaledInt: &base}
	if err := v.validate(); err != nil {
		t.Fatalf("scaled_int should validate: %v", err)
	}
	got, err := Template{}.renderValue(v)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if got != "((int)(250000L * SCALE))" {
		t.Fatalf("scaled_int render = %q", got)
	}
	bad := int64(0)
	if (Value{ScaledInt: &bad}).validate() == nil {
		t.Fatal("scaled_int base 0 should be rejected")
	}
}

// TestRenderExposeRuntimeType covers the object-exposure (O9) render mode:
// a plain object-returning getter prints the result's runtime class name; a
// then-chain, a Class return (getPropertyType) and a primitive return fall
// back to the ordinary print, so a legitimately returned Class is not read as
// a breakout.
func TestRenderExposeRuntimeType(t *testing.T) {
	index := idx(
		[3]string{"a.Bean", "getProperty", "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Object;"},
		[3]string{"a.Bean", "getPropertyType", "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Class;"},
		[3]string{"a.Bean", "isReadable", "(Ljava/lang/Object;Ljava/lang/String;)Z"},
	)
	base := func(method string, then []Step) Template {
		return Template{Input: "string", ExposeRuntimeType: true, Setup: Setup{Class: "a.Bean"},
			Call: Call{Method: method, Args: []Value{{New: &New{Class: "java.lang.Object"}}, {Arg: ival(0)}}, Then: then, PrintResult: true}}
	}
	exposed := "System.out.println(_res.getClass().getName());"

	src, _, err := base("getProperty", nil).Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, exposed) {
		t.Errorf("object getter did not expose runtime type:\n%s", src)
	}
	// A method whose declared return is Class returns one by design.
	src, _, err = base("getPropertyType", nil).Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, exposed) {
		t.Error("Class-returning method must not expose runtime type")
	}
	// A primitive return cannot be a runtime internal.
	src, _, err = base("isReadable", nil).Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, exposed) {
		t.Error("primitive return must not expose runtime type")
	}
	// A then-chain's final type is not this descriptor's return.
	src, _, err = base("getProperty", []Step{{Method: "toString"}}).Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, exposed) {
		t.Error("a then-chain must not expose runtime type")
	}
	// Without the flag the ordinary print stays.
	plain := base("getProperty", nil)
	plain.ExposeRuntimeType = false
	src, _, err = plain.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, exposed) || !strings.Contains(src, "String.valueOf(_res)") {
		t.Errorf("flag off should keep the ordinary print:\n%s", src)
	}
}

// TestRenderSurfaceDisclosure covers the canary-disclosure (O2) render mode:
// a reference-returning call prints text extracted from the result (a DOM
// document's element text, a drained stream) even without print_result, so a
// canary read into the result surfaces; a then-chain or a void/primitive
// return falls back to the ordinary behaviour.
func TestRenderSurfaceDisclosure(t *testing.T) {
	index := idx(
		[3]string{"a.P", "parse", "(Ljava/io/InputStream;)Lorg/w3c/dom/Document;"},
		[3]string{"a.P", "run", "(Ljava/lang/String;)V"},
	)
	doc := "_res instanceof org.w3c.dom.Document"
	node := "_res instanceof org.w3c.dom.Node"

	// Reference return, no print_result set: surfacing forces the print path
	// and the DOM extraction.
	tmpl := Template{Input: "raw-bytes", SurfaceDisclosure: true, Setup: Setup{Class: "a.P", Static: true},
		Call: Call{Method: "parse", Args: []Value{{Ref: "input"}}}}
	src, _, err := tmpl.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "Object _res =") || !strings.Contains(src, doc) || !strings.Contains(src, node) {
		t.Errorf("surface-disclosure did not emit result extraction:\n%s", src)
	}

	// A void return cannot carry a canary: no print path.
	tmpl2 := Template{Input: "string", SurfaceDisclosure: true, Setup: Setup{Class: "a.P", Static: true},
		Call: Call{Method: "run", Args: []Value{{Arg: ival(0)}}}}
	src, _, err = tmpl2.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, "Object _res =") {
		t.Errorf("void return must not be surfaced:\n%s", src)
	}

	// Flag off: ordinary behaviour (no extraction).
	off := tmpl
	off.SurfaceDisclosure = false
	src, _, err = off.Render(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, doc) {
		t.Errorf("flag off should not emit DOM extraction:\n%s", src)
	}
}

// TestRenderCoerceArgTypes checks that a String-valued argument (a[N]) and the
// materialised dest File are converted to the method's declared parameter type,
// so a sink taking a Path, File, int or char[] compiles instead of failing with
// an incompatible-types harness_error. A String parameter is left untouched.
func TestRenderCoerceArgTypes(t *testing.T) {
	index := idx(
		[3]string{"a.W", "zipFolder", "(Ljava/nio/file/Path;)Ljava/nio/file/Path;"},
		[3]string{"a.W", "readFile", "(Ljava/io/File;)V"},
		[3]string{"a.W", "atPort", "(I)V"},
		[3]string{"a.W", "withPassword", "([C)V"},
		[3]string{"a.W", "log", "(Ljava/lang/String;)V"},
		[3]string{"a.W", "fromDest", "(Ljava/nio/file/Path;)V"},
	)
	cases := []struct {
		name, method string
		args         []Value
		want         string
		absent       string
	}{
		{"string_to_path", "zipFolder", []Value{{Arg: ival(0)}}, "a.W.zipFolder(java.nio.file.Paths.get(a[1]))", ""},
		{"string_to_file", "readFile", []Value{{Arg: ival(0)}}, "a.W.readFile(new java.io.File(a[1]))", ""},
		{"string_to_int", "atPort", []Value{{Arg: ival(0)}}, "a.W.atPort(Integer.parseInt(a[1]))", ""},
		{"string_to_chars", "withPassword", []Value{{Arg: ival(0)}}, "a.W.withPassword(a[1].toCharArray())", ""},
		{"string_to_string_unchanged", "log", []Value{{Arg: ival(0)}}, "a.W.log(a[1])", "Paths.get"},
		{"dest_file_to_path", "fromDest", []Value{{Ref: "dest"}}, "a.W.fromDest(dest.toPath())", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tmpl := Template{Input: "string", Setup: Setup{Class: "a.W", Static: true},
				Call: Call{Method: c.method, Args: c.args}}
			src, _, err := tmpl.Render(index)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(src, c.want) {
				t.Errorf("want %q in:\n%s", c.want, src)
			}
			if c.absent != "" && strings.Contains(src, c.absent) {
				t.Errorf("did not expect %q in:\n%s", c.absent, src)
			}
		})
	}
}

func TestParamDescriptors(t *testing.T) {
	got := paramDescriptors("(Ljava/nio/file/Path;I[CLjava/lang/String;)V")
	want := []string{"Ljava/nio/file/Path;", "I", "[C", "Ljava/lang/String;"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("param %d = %q, want %q", i, got[i], want[i])
		}
	}
	if p := paramDescriptors("()V"); len(p) != 0 {
		t.Errorf("no-arg descriptor should have no params, got %v", p)
	}
}
