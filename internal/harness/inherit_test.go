package harness

import (
	"archive/zip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInheritedCallAndRecorder: the call is inherited from a superclass that
// is only on the classpath (not in the index), and the target sends the
// caller's value to an interface the template replaces with a recorder. The
// rendered harness resolves the declaring class from the jar, compiles, runs,
// and prints what the target sent. Skipped without a JDK.
func TestInheritedCallAndRecorder(t *testing.T) {
	javac, err := exec.LookPath("javac")
	if err != nil {
		t.Skip("javac not on PATH")
	}
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	dir := t.TempDir()
	src := map[string]string{
		"fx/Conn.java": "package fx; public interface Conn { Object search(String base, String filter); boolean isConnected(); void writeContent(String v, int b, int e); void put(char[] v, int b, int e); }",
		"fx/Base.java": "package fx; public abstract class Base { public String find(String name) { return lookup(name); } protected abstract String lookup(String name); }",
		"fx/Sub.java":  "package fx; public class Sub extends Base { private final Conn c; public Sub(String cfg, Conn c) { this.c = c; } protected String lookup(String n) { c.isConnected(); c.writeContent(\"<<\" + n + \">>\", 2, 2 + n.length()); c.put(\"[]\".toCharArray(), 1, 0); c.writeContent(\"whole\", 3, 9); Object r = c.search(\"dc=x\", \"(&(o=p)(n=\" + n + \"))\"); return String.valueOf(r); } }",
	}
	var files []string
	for name, body := range src {
		p := filepath.Join(dir, "src", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	classes := filepath.Join(dir, "classes")
	if out, err := exec.Command(javac, append([]string{"-d", classes}, files...)...).CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	jarPath := filepath.Join(dir, "out", "t.jar")
	if err := os.MkdirAll(filepath.Dir(jarPath), 0o755); err != nil {
		t.Fatal(err)
	}
	jf, err := os.Create(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(jf)
	for _, c := range []string{"fx/Conn.class", "fx/Base.class", "fx/Sub.class"} {
		b, err := os.ReadFile(filepath.Join(classes, c))
		if err != nil {
			t.Fatal(err)
		}
		w, _ := zw.Create(c)
		w.Write(b)
	}
	zw.Close()
	jf.Close()

	tmpl := Template{
		Input: "string",
		Setup: Setup{Class: "fx.Sub", Args: []Value{{String: strval("cfg")}, {Recorder: "fx.Conn"}}},
		Call:  Call{Method: "find", Args: []Value{{Arg: ival(0)}}},
	}
	ix := idx([3]string{"fx.Sub", "<init>", "(Ljava/lang/String;Lfx/Conn;)V"}, [3]string{"fx.Sub", "lookup", "(Ljava/lang/String;)Ljava/lang/String;"})
	if _, _, err := tmpl.Render(ix); err == nil {
		t.Fatal("inherited call resolved without a classpath")
	}
	code, invoked, err := tmpl.RenderWith(ix, ClasspathLookup(filepath.Join(dir, "out"), []string{"t.jar"}))
	if err != nil {
		t.Fatal(err)
	}
	if invoked != "fx.Base#find(Ljava/lang/String;)Ljava/lang/String;" {
		t.Fatalf("invoked = %q", invoked)
	}
	h := filepath.Join(dir, GeneratedHarnessName+".java")
	if err := os.WriteFile(h, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(java, "-cp", jarPath, h, dir, "x)(tkm=*").CombinedOutput()
	if err != nil {
		t.Fatalf("run: %v\n%s\n%s", err, out, code)
	}
	if !strings.Contains(string(out), "tekmerion-recorded search: (&(o=p)(n=x)(tkm=*))") || !strings.Contains(string(out), "tekmerion-recorded search: dc=x") {
		t.Fatalf("recorder output missing:\n%s", out)
	}
	// A (text, int, int) call records only the range; a range that does
	// not fit records the whole value, and a char[] is text too.
	for _, want := range []string{"tekmerion-recorded writeContent: x)(tkm=*\n", "tekmerion-recorded writeContent: whole\n", "tekmerion-recorded put: []\n"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("recorder output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "<<") {
		t.Fatalf("a ranged call recorded text outside its range:\n%s", out)
	}
	if strings.Contains(string(out), "isConnected") {
		t.Fatalf("a call without string arguments was recorded:\n%s", out)
	}

	// A recorder name must be a Java name.
	bad := tmpl
	bad.Setup.Args = []Value{{Recorder: "not a name"}}
	if bad.ValidateStructure() == nil {
		t.Fatal("bad recorder accepted")
	}
}

// A super class the lookup cannot read (nil, nil) ends the walk with an
// error rather than a nil dereference.
func TestInheritedFromClasspathUnreadSuper(t *testing.T) {
	lookup := func(class string) (*ClassDecl, error) {
		switch class {
		case "a.Child":
			return &ClassDecl{Name: "a.Child", Super: "a.Parent"}, nil
		case "a.Parent":
			return &ClassDecl{Name: "a.Parent", Super: "b.Missing"}, nil
		}
		return nil, nil
	}
	if _, _, err := inheritedFromClasspath(lookup, "a.Child", "run", ""); err == nil {
		t.Fatal("want an error for a method no readable super class declares")
	}
	if _, _, err := inheritedFromClasspath(lookup, "a.Unknown", "run", ""); err == nil {
		t.Fatal("want an error for an unreadable class")
	}
}
