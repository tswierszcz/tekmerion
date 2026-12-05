package intake

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testClass describes a class file assembled for tests.
type testClass struct {
	name, super string
	major       uint16
	access      uint16
	members     []testMember
	refs        []testRef
	strs        []string
	// padUtf8 adds unused constant pool entries, changing bytes but not structure.
	padUtf8 []string
}

type testMember struct {
	field        bool
	access       uint16
	name, desc   string
	codeAttrSize int
}

type testRef struct {
	tag               byte // 9 field, 10 method, 11 interface method
	owner, name, desc string
}

func (c testClass) bytes() []byte {
	var cp [][]byte
	index := map[string]uint16{}
	add := func(key string, e []byte) uint16 {
		if i, ok := index[key]; ok {
			return i
		}
		cp = append(cp, e)
		index[key] = uint16(len(cp))
		return index[key]
	}
	u2 := func(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
	utf := func(s string) uint16 {
		return add("U"+s, append(append([]byte{1}, u2(uint16(len(s)))...), s...))
	}
	class := func(s string) uint16 { return add("C"+s, append([]byte{7}, u2(utf(s))...)) }
	for _, p := range c.padUtf8 {
		utf(p)
	}
	this, super := class(c.name), class(c.super)
	for _, s := range c.strs {
		add("S"+s, append([]byte{8}, u2(utf(s))...))
	}
	for _, r := range c.refs {
		nt := add("N"+r.name+r.desc, append(append([]byte{12}, u2(utf(r.name))...), u2(utf(r.desc))...))
		add("R"+r.owner+r.name+r.desc, append(append([]byte{r.tag}, u2(class(r.owner))...), u2(nt)...))
	}
	code := utf("Code")
	type m struct {
		acc, name, desc uint16
		attr            int
	}
	var fields, methods []m
	for _, mm := range c.members {
		e := m{mm.access, utf(mm.name), utf(mm.desc), mm.codeAttrSize}
		if mm.field {
			fields = append(fields, e)
		} else {
			methods = append(methods, e)
		}
	}
	var b bytes.Buffer
	b.Write([]byte{0xCA, 0xFE, 0xBA, 0xBE, 0, 0})
	major := c.major
	if major == 0 {
		major = 52
	}
	b.Write(u2(major))
	b.Write(u2(uint16(len(cp) + 1)))
	for _, e := range cp {
		b.Write(e)
	}
	b.Write(u2(c.access | 0x0001))
	b.Write(u2(this))
	b.Write(u2(super))
	b.Write(u2(0))
	for _, list := range [][]m{fields, methods} {
		b.Write(u2(uint16(len(list))))
		for _, e := range list {
			b.Write(u2(e.acc))
			b.Write(u2(e.name))
			b.Write(u2(e.desc))
			if e.attr > 0 {
				b.Write(u2(1))
				b.Write(u2(code))
				b.Write(binary.BigEndian.AppendUint32(nil, uint32(e.attr)))
				b.Write(make([]byte, e.attr))
			} else {
				b.Write(u2(0))
			}
		}
	}
	b.Write(u2(0))
	return b.Bytes()
}

// lookupFactory models commons-text's StringLookupFactory: the vulnerable
// build refers to the URL lookup, the fixed one does not.
func lookupFactory(fixed bool, newerJavac bool) testClass {
	c := testClass{
		name: "org/demo/LookupFactory", super: "java/lang/Object",
		members: []testMember{
			{access: 0x0001, name: "<init>", desc: "()V", codeAttrSize: 5},
			{access: 0x0001, name: "defaults", desc: "(Ljava/util/Map;)V", codeAttrSize: 40},
			{field: true, access: 0x0019, name: "INSTANCE", desc: "Lorg/demo/LookupFactory;"},
		},
		refs: []testRef{
			{10, "java/lang/Object", "<init>", "()V"},
			{9, "org/demo/Lookup", "BASE64", "Lorg/demo/Lookup;"},
			{10, "java/nio/ByteBuffer", "flip", "()Ljava/nio/Buffer;"},
			{10, "java/lang/Object", "getClass", "()Ljava/lang/Class;"},
		},
		strs: []string{"base64"},
	}
	if !fixed {
		c.refs = append(c.refs, testRef{9, "org/demo/Lookup", "URL", "Lorg/demo/Lookup;"})
		c.strs = append(c.strs, "url")
	}
	if newerJavac {
		// Same source through a newer compiler: synthetic lambda body,
		// requireNonNull null check, covariant flip(), reordered pool,
		// different code length.
		c.padUtf8 = []string{"LineNumberTable", "SourceFile"}
		c.members[1].codeAttrSize = 44
		c.members = append(c.members, testMember{access: 0x100a, name: "lambda$defaults$0", desc: "(Ljava/lang/String;)V", codeAttrSize: 3})
		c.refs[2] = testRef{10, "java/nio/ByteBuffer", "flip", "()Ljava/nio/ByteBuffer;"}
		c.refs[3] = testRef{10, "java/util/Objects", "requireNonNull", "(Ljava/lang/Object;)Ljava/lang/Object;"}
		c.refs = append(c.refs, testRef{10, "org/demo/LookupFactory", "lambda$defaults$0", "(Ljava/lang/String;)V"})
	}
	return c
}

func TestParseClassStructure(t *testing.T) {
	cs, err := parseClassStructure(lookupFactory(false, true).bytes())
	if err != nil {
		t.Fatal(err)
	}
	if cs.Name != "org/demo/LookupFactory" || len(cs.SyntheticMembers) != 1 {
		t.Fatalf("unexpected structure: %+v", cs)
	}
	for _, bad := range [][]byte{nil, {0xCA, 0xFE}, []byte("not a class"), lookupFactory(false, false).bytes()[:30]} {
		if _, err := parseClassStructure(bad); err == nil {
			t.Fatalf("accepted malformed class %x", bad)
		}
	}
}

func TestCompareStructures(t *testing.T) {
	jar := func(c testClass) map[string][]byte { return map[string][]byte{c.name + ".class": c.bytes()} }
	vuln := jar(lookupFactory(false, false))
	vulnRebuilt := jar(lookupFactory(false, true))
	fixedRebuilt := jar(lookupFactory(true, true))
	if bytes.Equal(vuln["org/demo/LookupFactory.class"], vulnRebuilt["org/demo/LookupFactory.class"]) {
		t.Fatal("test rebuild should differ in bytes")
	}
	if m, c := compareStructures(vuln, vulnRebuilt); m != 1 || len(c) != 0 {
		t.Fatalf("same source through another compiler: matched=%d conflicts=%v", m, c)
	}
	// A body-only fix (no member added or removed) still changes what the
	// code refers to.
	if m, c := compareStructures(vuln, fixedRebuilt); m != 0 || len(c) != 1 || c[0] != "structure-diff:org/demo/LookupFactory.class" {
		t.Fatalf("fixed build must differ: matched=%d conflicts=%v", m, c)
	}
	// A removed public method and an extra class are conflicts too.
	other := lookupFactory(false, false)
	other.members = other.members[:1]
	extra := testClass{name: "org/demo/Extra", super: "java/lang/Object"}
	two := jar(other)
	two["org/demo/Extra.class"] = extra.bytes()
	if _, c := compareStructures(vuln, two); strings.Join(c, ",") != "only-in-prepared:org/demo/Extra.class,structure-diff:org/demo/LookupFactory.class" {
		t.Fatalf("unexpected conflicts: %v", c)
	}
	// Anonymous classes: older javac set ACC_FINAL, newer does not.
	anonOld := testClass{name: "org/demo/LookupFactory$2", super: "java/lang/ThreadLocal", access: accFinal}
	anonNew := anonOld
	anonNew.access = 0
	if m, c := compareStructures(jar(anonOld), jar(anonNew)); m != 1 || len(c) != 0 {
		t.Fatalf("anonymous class final flag must be ignored: matched=%d conflicts=%v", m, c)
	}
	named := testClass{name: "org/demo/Named", super: "java/lang/Object", access: accFinal}
	namedOpen := named
	namedOpen.access = 0
	if _, c := compareStructures(jar(named), jar(namedOpen)); len(c) != 1 {
		t.Fatalf("final flag on a named class must count: %v", c)
	}
	// A synthetic class on one side only is ignored.
	syn := testClass{name: "org/demo/LookupFactory$1", super: "java/lang/Object", access: accSynthetic}
	withSyn := jar(lookupFactory(false, true))
	withSyn["org/demo/LookupFactory$1.class"] = syn.bytes()
	if m, c := compareStructures(vuln, withSyn); m != 1 || len(c) != 0 {
		t.Fatalf("synthetic class must be ignored: matched=%d conflicts=%v", m, c)
	}
}

func TestIntakeStructureMatchedCorrespondence(t *testing.T) {
	dir := t.TempDir()
	name := "org/demo/LookupFactory.class"
	makePreparedWork(t, filepath.Join(dir, "work"), map[string][]byte{name: lookupFactory(false, true).bytes()})
	spec := Spec{
		Schema: SpecSchema,
		Goal:   GoalConfirmCVE,
		Target: TargetInput{
			Binary: "published.jar",
			Source: &SourceInput{Repository: "https://example.invalid/demo", Revision: strings.Repeat("a", 40), PreparedWork: "work"},
		},
		CVE:     &CVEInput{ID: "GHSA-aaaa-bbbb-cccc"},
		Budgets: StageBudgets{Confirmation: testBudget("1")},
	}
	run := func(classBytes []byte) *Prepared {
		t.Helper()
		makeJAR(t, filepath.Join(dir, "published.jar"), "1.0.0", map[string][]byte{name: classBytes})
		raw, _ := json.Marshal(spec)
		p, err := PrepareSpec(spec, raw, dir, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := run(lookupFactory(false, false).bytes())
	c := p.Correspondence
	if c.Status != CorrespondenceStructureMatched || c.MatchedClasses != 1 || c.BytecodeDiffClasses != 1 || len(c.ConflictingClasses) != 0 {
		t.Fatalf("expected structure_matched, got %+v", c)
	}
	if !strings.Contains(strings.Join(p.Gaps, "\n"), "correspondence is structural only") {
		t.Fatalf("structure_matched must record its limit as a gap: %v", p.Gaps)
	}
	p = run(lookupFactory(true, false).bytes())
	c = p.Correspondence
	if c.Status != CorrespondenceConflicting || c.MatchedClasses != 0 || !strings.Contains(c.Reason, "in 1 class entries") {
		t.Fatalf("expected conflicting for the fixed build, got %+v", c)
	}
	b, _ := json.Marshal(c)
	if !strings.Contains(string(b), `"matched_classes":0`) {
		t.Fatalf("matched_classes 0 must be recorded: %s", b)
	}
}
