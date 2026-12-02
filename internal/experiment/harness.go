package experiment

import (
	"fmt"
	"regexp"
)

// A harness template renders the Java harness from typed holes instead of
// free-form source (OW-6). Every harness across the pilots has one shape:
// materialise the case input, construct and configure the target object, make
// one public API call, catch any throwable and print the harness-result line.
// The template fills only the three varying holes — input, setup, call — with
// value tokens, never code, so a spec cannot smuggle arbitrary Java. The class
// and method actually under test (setup.class and call.method) must resolve to
// a build-verified entry of the prepared source index; other names (support
// construction, the mapper interface) only have to be syntactic Java
// references, with javac against the pinned classpath as the backstop.

// Template is the parameterised harness of an experiment spec.
type Template struct {
	Input string `json:"input"` // string | archive-file | archive-bytes
	Setup Setup  `json:"setup"`
	Call  Call   `json:"call"`
}

// Setup constructs the target object and configures it.
type Setup struct {
	Class string      `json:"class"`
	Args  []Value     `json:"constructor_args"`
	Calls []SetupCall `json:"calls"`
}

// SetupCall is one configuration call on the constructed object; Then chains
// further calls onto its return value (createArg().setValue(x)).
type SetupCall struct {
	Method string  `json:"method"`
	Args   []Value `json:"args"`
	Then   []Step  `json:"then,omitempty"`
}

// Call is the single public API call under test; Then chains calls onto its
// return value (execute().waitFor()).
type Call struct {
	Method string `json:"method"`
	// DeclaringClass names where the method is declared when it is inherited
	// (ZipUnArchiver.extract() is declared on AbstractUnArchiver). Empty means
	// setup.class. The index keys methods by declaring class, so an inherited
	// call must name it.
	DeclaringClass string  `json:"declaring_class,omitempty"`
	Descriptor     string  `json:"descriptor,omitempty"`
	Args           []Value `json:"args"`
	Then           []Step  `json:"then,omitempty"`
}

// Step is a chained call on a preceding expression's return value.
type Step struct {
	Method string  `json:"method"`
	Args   []Value `json:"args"`
}

// New constructs a support object (a logger, a wrapper); its class is not
// required to be in the index, only a syntactic reference.
type New struct {
	Class string  `json:"class"`
	Args  []Value `json:"args"`
}

// Value is exactly one value token. dest is the confinement directory (File),
// input the materialised case input, arg a case argument (String), and the
// literals and references cover the rest. identity is a single-method
// String->String mapper; field is a static field reference; new constructs a
// support object.
type Value struct {
	Ref      string  `json:"ref,omitempty"`    // "dest" | "input"
	Arg      *int    `json:"arg,omitempty"`    // case-argument index, 0-based
	String   *string `json:"string,omitempty"` // string literal
	Int      *int64  `json:"int,omitempty"`    // int literal
	Bool     *bool   `json:"bool,omitempty"`   // boolean literal
	Null     bool    `json:"null,omitempty"`   // null literal
	Identity string  `json:"identity,omitempty"`
	Field    string  `json:"field,omitempty"`
	New      *New    `json:"new,omitempty"`
}

var (
	fqnPattern    = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)
	javaIDPattern = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	fieldPattern  = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*#[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// validateStructure checks the template's vocabulary and shapes without the
// index: inputs, method and class name syntax, value token exclusivity. Index
// resolution happens in render.
func (t Template) validateStructure() error {
	switch t.Input {
	case "string", "archive-file", "archive-bytes":
	default:
		return fmt.Errorf("harness_template input must be string, archive-file or archive-bytes")
	}
	if !fqnPattern.MatchString(t.Setup.Class) {
		return fmt.Errorf("setup.class %q is not a Java class name", t.Setup.Class)
	}
	if !javaIDPattern.MatchString(t.Call.Method) {
		return fmt.Errorf("call.method %q is not a Java method name", t.Call.Method)
	}
	if t.Call.Descriptor != "" && !descriptorPattern.MatchString(t.Call.Descriptor) {
		return fmt.Errorf("call.descriptor %q is not a method descriptor", t.Call.Descriptor)
	}
	if t.Call.DeclaringClass != "" && !fqnPattern.MatchString(t.Call.DeclaringClass) {
		return fmt.Errorf("call.declaring_class %q is not a Java class name", t.Call.DeclaringClass)
	}
	for _, a := range t.Setup.Args {
		if err := a.validate(); err != nil {
			return fmt.Errorf("constructor_args: %w", err)
		}
	}
	steps := func(method string, args []Value, then []Step) error {
		if !javaIDPattern.MatchString(method) {
			return fmt.Errorf("method %q is not a Java method name", method)
		}
		for _, a := range args {
			if err := a.validate(); err != nil {
				return err
			}
		}
		for _, st := range then {
			if !javaIDPattern.MatchString(st.Method) {
				return fmt.Errorf("then method %q is not a Java method name", st.Method)
			}
			for _, a := range st.Args {
				if err := a.validate(); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if len(t.Setup.Calls) > 8 {
		return fmt.Errorf("setup allows at most 8 configuration calls")
	}
	for _, c := range t.Setup.Calls {
		if err := steps(c.Method, c.Args, c.Then); err != nil {
			return fmt.Errorf("setup call %s: %w", c.Method, err)
		}
	}
	if err := steps(t.Call.Method, t.Call.Args, t.Call.Then); err != nil {
		return fmt.Errorf("call: %w", err)
	}
	return nil
}

var descriptorPattern = regexp.MustCompile(`^\(.*\).+$`)

// validate rejects a value token that sets no field or more than one.
func (v Value) validate() error {
	n := 0
	for _, set := range []bool{v.Ref != "", v.Arg != nil, v.String != nil, v.Int != nil, v.Bool != nil, v.Null, v.Identity != "", v.Field != "", v.New != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("a value token sets exactly one of ref, arg, string, int, bool, null, identity, field or new")
	}
	switch {
	case v.Ref != "" && v.Ref != "dest" && v.Ref != "input":
		return fmt.Errorf("ref must be dest or input")
	case v.Arg != nil && (*v.Arg < 0 || *v.Arg > 15):
		return fmt.Errorf("arg index out of range")
	case v.Identity != "" && !fieldPattern.MatchString(v.Identity):
		return fmt.Errorf("identity must be interface#method")
	case v.Field != "" && !fieldPattern.MatchString(v.Field):
		return fmt.Errorf("field must be class#FIELD")
	case v.New != nil:
		if !fqnPattern.MatchString(v.New.Class) {
			return fmt.Errorf("new.class %q is not a Java class name", v.New.Class)
		}
		for _, a := range v.New.Args {
			if err := a.validate(); err != nil {
				return err
			}
		}
	}
	return nil
}
