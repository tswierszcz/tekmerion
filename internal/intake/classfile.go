package intake

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Class structure comparison for binary/source correspondence.
//
// A published JAR and a TM1 rebuild of the same commit almost never share
// class bytes: compiler version, debug attributes and constant-pool order
// differ. Comparing bytes alone therefore cannot tell the right version from
// the wrong one. classStructure reduces a class file to what a source change
// moves and a compiler change does not: the class header, its non-synthetic
// fields and methods, and the members and string constants its code refers
// to, after normalizing known javac idioms. Instruction sequences are not
// compared, so a change that adds or removes no member, member reference or
// string constant stays invisible; structure_matched records that limit.

const (
	accSynthetic = 0x1000
	accSuper     = 0x0020 // set or not depending on the compiler; irrelevant to source
	accFinal     = 0x0010
)

// anonymousClass reports a binary name whose last $-segment is numeric
// (Outer$1), the javac naming of anonymous classes.
func anonymousClass(name string) bool {
	i := strings.LastIndexByte(name, '$')
	if i < 0 || i == len(name)-1 {
		return false
	}
	for _, r := range name[i+1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type classStructure struct {
	Name      string
	Synthetic bool
	// Lines is the sorted normalized description; Hash fingerprints it.
	Lines []string
	Hash  string
	// SyntheticMembers are owner.name+desc of compiler-generated members, so
	// references to them from either side can be dropped.
	SyntheticMembers []string
	refs             []memberRef
	strs             []string
}

type memberRef struct{ owner, name, desc string }

// javacIdiomRefs are references javac versions emit for the same source
// (implicit null checks: getClass() before JDK 9, Objects.requireNonNull
// after), so they say nothing about the source revision.
var javacIdiomRefs = map[string]bool{
	"java/lang/Object.getClass()Ljava/lang/Class;":                           true,
	"java/util/Objects.requireNonNull(Ljava/lang/Object;)Ljava/lang/Object;": true,
}

// parseClassStructure reads the constant pool, header, members and member
// references of one class file. It never executes or resolves anything.
func parseClassStructure(b []byte) (*classStructure, error) {
	r := &classReader{b: b}
	if r.u4() != 0xCAFEBABE {
		return nil, fmt.Errorf("not a class file")
	}
	r.u2() // minor
	r.u2() // major: a rebuild for the same target matches; a different target shows up as other differences
	n := int(r.u2())
	type entry struct {
		tag  byte
		a, b uint16
		utf  string
	}
	cp := make([]entry, n)
	for i := 1; i < n && r.err == nil; i++ {
		tag := r.u1()
		e := entry{tag: tag}
		switch tag {
		case 1: // Utf8
			l := int(r.u2())
			e.utf = string(r.bytes(l))
		case 3, 4: // Integer, Float
			r.skip(4)
		case 5, 6: // Long, Double take two slots
			r.skip(8)
			cp[i] = e
			i++
			continue
		case 7, 8, 16, 19, 20: // Class, String, MethodType, Module, Package
			e.a = r.u2()
		case 9, 10, 11, 12, 17, 18: // Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
			e.a, e.b = r.u2(), r.u2()
		case 15: // MethodHandle
			r.skip(1)
			e.a = r.u2()
		default:
			return nil, fmt.Errorf("unknown constant pool tag %d", tag)
		}
		cp[i] = e
	}
	if r.err != nil {
		return nil, r.err
	}
	utf := func(i uint16) (string, error) {
		if int(i) <= 0 || int(i) >= n || cp[i].tag != 1 {
			return "", fmt.Errorf("bad utf8 index %d", i)
		}
		return cp[i].utf, nil
	}
	className := func(i uint16) (string, error) {
		if i == 0 {
			return "", nil
		}
		if int(i) >= n || cp[i].tag != 7 {
			return "", fmt.Errorf("bad class index %d", i)
		}
		return utf(cp[i].a)
	}

	cs := &classStructure{}
	access := r.u2()
	this, err := className(r.u2())
	if err != nil {
		return nil, err
	}
	super, err := className(r.u2())
	if err != nil {
		return nil, err
	}
	cs.Name = this
	cs.Synthetic = access&accSynthetic != 0
	var ifaces []string
	for i, c := 0, int(r.u2()); i < c && r.err == nil; i++ {
		s, err := className(r.u2())
		if err != nil {
			return nil, err
		}
		ifaces = append(ifaces, s)
	}
	sort.Strings(ifaces)
	classAccess := access &^ (accSynthetic | accSuper)
	if anonymousClass(this) {
		// javac before JDK 9 marked anonymous classes final; later ones do not.
		classAccess &^= accFinal
	}
	lines := []string{fmt.Sprintf("C %04x %s extends %s implements %s", classAccess, this, super, strings.Join(ifaces, ","))}
	for _, kind := range []string{"F", "M"} {
		for i, c := 0, int(r.u2()); i < c && r.err == nil; i++ {
			acc := r.u2()
			name, err := utf(r.u2())
			if err != nil {
				return nil, err
			}
			desc, err := utf(r.u2())
			if err != nil {
				return nil, err
			}
			for j, ac := 0, int(r.u2()); j < ac && r.err == nil; j++ {
				r.u2()
				r.skip(int(r.u4()))
			}
			if acc&accSynthetic != 0 {
				cs.SyntheticMembers = append(cs.SyntheticMembers, this+"."+name+desc)
				continue
			}
			lines = append(lines, fmt.Sprintf("%s %04x %s%s", kind, acc, name, desc))
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	for i := 1; i < n; i++ {
		e := cp[i]
		switch e.tag {
		case 8:
			s, err := utf(e.a)
			if err != nil {
				return nil, err
			}
			cs.strs = append(cs.strs, s)
		case 9, 10, 11:
			owner, err := className(e.a)
			if err != nil {
				return nil, err
			}
			if int(e.b) >= n || cp[e.b].tag != 12 {
				return nil, fmt.Errorf("bad name-and-type index %d", e.b)
			}
			name, err := utf(cp[e.b].a)
			if err != nil {
				return nil, err
			}
			desc, err := utf(cp[e.b].b)
			if err != nil {
				return nil, err
			}
			cs.refs = append(cs.refs, memberRef{owner, name, desc})
		}
	}
	cs.Lines = lines
	return cs, nil
}

// finalize adds the normalized references to Lines and computes Hash.
// synthetic holds compiler-generated members of both binaries.
func (cs *classStructure) finalize(synthetic map[string]bool) {
	lines := append([]string{}, cs.Lines...)
	seen := map[string]bool{}
	add := func(l string) {
		if !seen[l] {
			seen[l] = true
			lines = append(lines, l)
		}
	}
	for _, s := range cs.strs {
		add("S " + s)
	}
	for _, ref := range cs.refs {
		key := ref.owner + "." + ref.name + ref.desc
		if javacIdiomRefs[key] || synthetic[key] || compilerGeneratedName(ref.name) {
			continue
		}
		desc := ref.desc
		if jdkOwner(ref.owner) && strings.HasPrefix(desc, "(") {
			// Compiling against a newer JDK without --release links to
			// covariant overrides (ByteBuffer.flip()Ljava/nio/ByteBuffer;
			// instead of ...Buffer;): keep only the parameters.
			desc = desc[:strings.IndexByte(desc, ')')+1]
		}
		add("R " + ref.owner + "." + ref.name + desc)
	}
	sort.Strings(lines)
	cs.Lines = lines
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	cs.Hash = "sha256:" + hex.EncodeToString(h[:])
}

func compilerGeneratedName(name string) bool {
	return strings.HasPrefix(name, "lambda$") || strings.HasPrefix(name, "access$") || name == "$values" || strings.HasPrefix(name, "$SwitchMap$") || name == "$assertionsDisabled"
}

func jdkOwner(owner string) bool {
	for _, p := range []string{"java/", "javax/", "jdk/", "sun/"} {
		if strings.HasPrefix(owner, p) {
			return true
		}
	}
	return false
}

// compareStructures compares two binaries class by class after normalization.
// It returns the number of matching non-synthetic classes and the conflicts
// (only-in-supplied, only-in-prepared, structure-diff, unparsable).
func compareStructures(supplied, prepared map[string][]byte) (matched int, conflicts []string) {
	parse := func(classes map[string][]byte, side string) map[string]*classStructure {
		out := map[string]*classStructure{}
		for name, b := range classes {
			cs, err := parseClassStructure(b)
			if err != nil {
				conflicts = append(conflicts, "unparsable-"+side+":"+name)
				continue
			}
			if !cs.Synthetic {
				out[name] = cs
			}
		}
		return out
	}
	a, b := parse(supplied, "supplied"), parse(prepared, "prepared")
	synthetic := map[string]bool{}
	for _, m := range []map[string]*classStructure{a, b} {
		for _, cs := range m {
			for _, s := range cs.SyntheticMembers {
				synthetic[s] = true
			}
		}
	}
	for _, m := range []map[string]*classStructure{a, b} {
		for _, cs := range m {
			cs.finalize(synthetic)
		}
	}
	for name, cs := range a {
		other, ok := b[name]
		switch {
		case !ok:
			conflicts = append(conflicts, "only-in-supplied:"+name)
		case other.Hash != cs.Hash:
			conflicts = append(conflicts, "structure-diff:"+name)
		default:
			matched++
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			conflicts = append(conflicts, "only-in-prepared:"+name)
		}
	}
	sort.Strings(conflicts)
	return matched, conflicts
}

type classReader struct {
	b   []byte
	off int
	err error
}

func (r *classReader) need(n int) bool {
	if r.err != nil {
		return false
	}
	if n < 0 || r.off+n > len(r.b) {
		r.err = fmt.Errorf("truncated class file")
		return false
	}
	return true
}

func (r *classReader) u1() byte {
	if !r.need(1) {
		return 0
	}
	v := r.b[r.off]
	r.off++
	return v
}

func (r *classReader) u2() uint16 {
	if !r.need(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(r.b[r.off:])
	r.off += 2
	return v
}

func (r *classReader) u4() uint32 {
	if !r.need(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

func (r *classReader) bytes(n int) []byte {
	if !r.need(n) {
		return nil
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v
}

func (r *classReader) skip(n int) { r.bytes(n) }
