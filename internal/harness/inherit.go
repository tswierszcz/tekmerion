package harness

import (
	"archive/zip"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// ClassLookup reads a class's declaration (super class and declared methods)
// from the pinned classpath. Render uses it to resolve a method the call
// inherits from a class outside the prepared source index, typically a
// superclass in a dependency (Kerby's LdapIdentityBackend inherits getIdentity
// from AbstractIdentityBackend in kerb-identity).
type ClassLookup func(class string) (*ClassDecl, error)

// ClassDecl is what Render needs of one class file.
type ClassDecl struct {
	Name    string
	Super   string // "" for java.lang.Object or an unread super class
	Methods []MethodDecl
}

// MethodDecl is one declared method.
type MethodDecl struct {
	Name       string
	Descriptor string
	Public     bool
	Static     bool
}

// maxInheritDepth bounds the superclass walk.
const maxInheritDepth = 16

// inheritedFromClasspath walks the superclasses of class (class itself
// excluded, since the index already answered for it) and returns the first
// class declaring a public instance method of that name, with its descriptor.
// Several public overloads there need call.descriptor.
func inheritedFromClasspath(lookup ClassLookup, class, method, descriptor string) (string, string, error) {
	if lookup == nil {
		return "", "", fmt.Errorf("no classpath to resolve inherited %s#%s", class, method)
	}
	c, err := lookup(class)
	if err != nil {
		return "", "", err
	}
	for depth := 0; c != nil && c.Super != "" && depth < maxInheritDepth; depth++ {
		if c, err = lookup(c.Super); err != nil {
			return "", "", err
		}
		if c == nil {
			// The super class is off the classpath (java.*, or a jar the
			// pin left out): the walk ends without an answer.
			break
		}
		var descs []string
		for _, m := range c.Methods {
			if m.Name == method && m.Public && !m.Static && (descriptor == "" || m.Descriptor == descriptor) {
				descs = append(descs, m.Descriptor)
			}
		}
		switch len(descs) {
		case 0:
			continue
		case 1:
			return c.Name, descs[0], nil
		default:
			return "", "", fmt.Errorf("%s#%s is overloaded (%d) on %s; set call.descriptor", class, method, len(descs), c.Name)
		}
	}
	return "", "", fmt.Errorf("method %s#%s is neither in the prepared target nor inherited from a superclass on the classpath", class, method)
}

// ClasspathLookup reads class files from the pinned classpath (jar paths
// relative to dir, the prepared work's out/ directory); the first jar holding
// the class wins.
// java.* classes are not on the pinned classpath; their lookup ends the walk.
func ClasspathLookup(dir string, classpath []string) ClassLookup {
	cache := map[string]*ClassDecl{}
	return func(class string) (*ClassDecl, error) {
		if c, ok := cache[class]; ok {
			return c, nil
		}
		if strings.HasPrefix(class, "java.") || strings.HasPrefix(class, "javax.") {
			cache[class] = nil
			return nil, nil
		}
		entry := strings.ReplaceAll(class, ".", "/") + ".class"
		for _, jar := range classpath {
			zr, err := zip.OpenReader(filepath.Join(dir, jar))
			if err != nil {
				continue
			}
			for _, f := range zr.File {
				if f.Name != entry {
					continue
				}
				rc, err := f.Open()
				if err != nil {
					zr.Close()
					return nil, err
				}
				b, err := io.ReadAll(io.LimitReader(rc, 16<<20))
				rc.Close()
				zr.Close()
				if err != nil {
					return nil, err
				}
				c, err := parseClassDecl(b)
				if err != nil {
					return nil, fmt.Errorf("%s in %s: %w", entry, jar, err)
				}
				cache[class] = c
				return c, nil
			}
			zr.Close()
		}
		cache[class] = nil
		return nil, nil
	}
}

// parseClassDecl reads the class name, super class and declared methods of a
// class file. It skips everything else.
func parseClassDecl(b []byte) (*ClassDecl, error) {
	p := 0
	need := func(n int) error {
		if p+n > len(b) {
			return fmt.Errorf("truncated class file")
		}
		return nil
	}
	u2 := func() (int, error) {
		if err := need(2); err != nil {
			return 0, err
		}
		v := int(binary.BigEndian.Uint16(b[p:]))
		p += 2
		return v, nil
	}
	if err := need(10); err != nil || binary.BigEndian.Uint32(b) != 0xCAFEBABE {
		return nil, fmt.Errorf("not a class file")
	}
	p = 8
	count, err := u2()
	if err != nil {
		return nil, err
	}
	utf8 := map[int]string{}
	classRef := map[int]int{}
	for i := 1; i < count; i++ {
		if err := need(1); err != nil {
			return nil, err
		}
		tag := b[p]
		p++
		switch tag {
		case 1:
			n, err := u2()
			if err != nil {
				return nil, err
			}
			if err := need(n); err != nil {
				return nil, err
			}
			utf8[i] = string(b[p : p+n])
			p += n
		case 7:
			n, err := u2()
			if err != nil {
				return nil, err
			}
			classRef[i] = n
		case 8, 16, 19, 20:
			p += 2
		case 15:
			p += 3
		case 3, 4, 9, 10, 11, 12, 17, 18:
			p += 4
		case 5, 6:
			p += 8
			i++
		default:
			return nil, fmt.Errorf("unknown constant pool tag %d", tag)
		}
	}
	name := func(classIdx int) string {
		return strings.ReplaceAll(utf8[classRef[classIdx]], "/", ".")
	}
	if _, err := u2(); err != nil { // access flags
		return nil, err
	}
	this, err := u2()
	if err != nil {
		return nil, err
	}
	super, err := u2()
	if err != nil {
		return nil, err
	}
	c := &ClassDecl{Name: name(this)}
	if super != 0 {
		c.Super = name(super)
	}
	ifaces, err := u2()
	if err != nil {
		return nil, err
	}
	p += 2 * ifaces
	skipMembers := func(collect bool) error {
		n, err := u2()
		if err != nil {
			return err
		}
		for i := 0; i < n; i++ {
			acc, err := u2()
			if err != nil {
				return err
			}
			ni, err := u2()
			if err != nil {
				return err
			}
			di, err := u2()
			if err != nil {
				return err
			}
			if collect {
				c.Methods = append(c.Methods, MethodDecl{Name: utf8[ni], Descriptor: utf8[di], Public: acc&0x0001 != 0, Static: acc&0x0008 != 0})
			}
			attrs, err := u2()
			if err != nil {
				return err
			}
			for j := 0; j < attrs; j++ {
				p += 2
				if err := need(4); err != nil {
					return err
				}
				l := int(binary.BigEndian.Uint32(b[p:]))
				p += 4
				if err := need(l); err != nil {
					return err
				}
				p += l
			}
		}
		return nil
	}
	if err := skipMembers(false); err != nil { // fields
		return nil, err
	}
	if err := skipMembers(true); err != nil { // methods
		return nil, err
	}
	return c, nil
}
