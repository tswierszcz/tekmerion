package harness

import (
	"fmt"
	"regexp"
	"sort"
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
	Input string `json:"input"` // string | archive-file | archive-bytes | raw-file | raw-bytes | base64-bytes | sentinel-bytes
	Setup Setup  `json:"setup"`
	Call  Call   `json:"call"`
	// MeasureAllocation makes the harness record the calling thread's allocated
	// bytes across the call under test and print them on a
	// "tekmerion-metric allocated_bytes <n>" line. It feeds the O7
	// amplification oracle a true allocation signal, since the sandbox's
	// peak_rss is a committed-memory figure that does not track per-call
	// allocation.
	MeasureAllocation bool `json:"measure_allocation,omitempty"`
	// ExposeRuntimeType makes a print_result harness print the resolved
	// object's runtime class name (_res.getClass().getName()) instead of its
	// toString. The O9 object-exposure oracle decides on that runtime type:
	// a property path that resolves to a Class, ClassLoader or other runtime
	// internal has escaped the bean's data properties. It is a render-time
	// flag the experiment sets for the object-exposure default spec, not part
	// of a Hunt candidate's proposal. It applies only to a plain terminal
	// call (no then-chain) whose declared return type is a reference type
	// other than java.lang.Class; for anything else (a then-chain, a
	// primitive, or a method that returns Class by design such as
	// getPropertyType) the harness prints normally, so a legitimately
	// returned Class is not mistaken for a breakout.
	ExposeRuntimeType bool `json:"-"`
	// SurfaceDisclosure forces the print_result path (even when the template
	// did not set it) and, for a reference-typed terminal call, prints text
	// extracted from the result — a DOM node's text content, a drained
	// InputStream/Reader, raw bytes as UTF-8 — so a canary read into the
	// returned object reaches stdout for the canary-disclosure oracle. A
	// render-time flag the experiment sets from the spec, like
	// ExposeRuntimeType; not part of a Hunt candidate's proposal.
	SurfaceDisclosure bool `json:"-"`
}

// Setup constructs (or names, when Static is true) the target object and
// configures it. Factory names an optional static factory method on Class
// called with Args to obtain the receiver instead of calling new Class(Args).
type Setup struct {
	Class   string      `json:"class"`
	Static  bool        `json:"static,omitempty"`
	Factory string      `json:"factory,omitempty"`
	Args    []Value     `json:"constructor_args,omitempty"`
	Calls   []SetupCall `json:"calls,omitempty"`
}

// SetupCall is one configuration call on the constructed object; Then chains
// further calls onto its return value (createArg().setValue(x)).
type SetupCall struct {
	Method string  `json:"method"`
	Args   []Value `json:"args"`
	Then   []Step  `json:"then,omitempty"`
}

// Call is the single public API call under test; Then chains calls onto its
// return value (execute().waitFor()). PrintResult prints a non-void return
// value to stdout (decoding byte[] as UTF-8) for output-based oracles such as
// canary-disclosure (O2).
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
	PrintResult    bool    `json:"print_result,omitempty"`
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
// input the materialised case input, nonce the per-case oracle nonce (String),
// arg a case argument (String), and the literals and references cover the rest.
// identity is a single-method String->String mapper; field is a static field
// reference; new constructs a support object.
type Value struct {
	Ref    string  `json:"ref,omitempty"`    // "dest" | "input" | "nonce" | "endpoint"
	Arg    *int    `json:"arg,omitempty"`    // case-argument index, 0-based
	String *string `json:"string,omitempty"` // string literal
	Int    *int64  `json:"int,omitempty"`    // int literal
	// ScaledInt is a base integer the harness multiplies by the per-case
	// SCALE (system property tekmerion.scale, default 1) and casts to int:
	// it renders as (int)(base * SCALE). It lets one O7 template drive a
	// value-sized workload (e.g. list.get(base*scale)) across scaled cases,
	// which a String arg or a shared int literal cannot express.
	ScaledInt *int64 `json:"scaled_int,omitempty"`
	Bool      *bool  `json:"bool,omitempty"` // boolean literal
	Null      bool   `json:"null,omitempty"` // null literal
	Identity  string `json:"identity,omitempty"`
	Field     string `json:"field,omitempty"`
	New       *New   `json:"new,omitempty"`
	// Recorder is a Java interface the harness implements with a recording
	// stand-in (java.lang.reflect.Proxy): every call prints each CharSequence
	// argument on its own "tekmerion-recorded <method>: <arg>" line and
	// returns a neutral default (false, 0, null). It replaces an external
	// service the target talks to (an LDAP connection, a JDBC connection, a
	// directory context), so what the target sends becomes captured output
	// for the O5 parsers.
	Recorder string `json:"recorder,omitempty"`
}

var (
	fqnPattern    = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)
	javaIDPattern = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	fieldPattern  = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*#[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// ValidateStructure checks the template's vocabulary and shapes without the
// index: inputs, method and class name syntax, value token exclusivity. Index
// resolution happens in render.
func (t Template) ValidateStructure() error {
	switch t.Input {
	case "string", "archive-file", "archive-bytes", "raw-file", "raw-bytes", "base64-bytes", "sentinel-bytes":
	default:
		return fmt.Errorf("harness_template input must be string, archive-file, archive-bytes, raw-file, raw-bytes, base64-bytes or sentinel-bytes")
	}
	if !fqnPattern.MatchString(t.Setup.Class) {
		return fmt.Errorf("setup.class %q is not a Java class name", t.Setup.Class)
	}
	if t.Setup.Static {
		if t.Setup.Factory != "" || len(t.Setup.Args) > 0 || len(t.Setup.Calls) > 0 {
			return fmt.Errorf("setup.static cannot be combined with factory, constructor_args or setup calls")
		}
	}
	if t.Setup.Factory != "" && !javaIDPattern.MatchString(t.Setup.Factory) {
		return fmt.Errorf("setup.factory %q is not a Java method name", t.Setup.Factory)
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

// RefersTo reports whether any value token of the template, at any depth,
// is {"ref": ref}.
func (t Template) RefersTo(ref string) bool {
	var vals func([]Value) bool
	vals = func(vs []Value) bool {
		for _, v := range vs {
			if v.Ref == ref || (v.New != nil && vals(v.New.Args)) {
				return true
			}
		}
		return false
	}
	steps := func(st []Step) bool {
		for _, s := range st {
			if vals(s.Args) {
				return true
			}
		}
		return false
	}
	if vals(t.Setup.Args) || vals(t.Call.Args) || steps(t.Call.Then) {
		return true
	}
	for _, c := range t.Setup.Calls {
		if vals(c.Args) || steps(c.Then) {
			return true
		}
	}
	return false
}

// UsesScaledInt reports whether any value token of the template, at any depth,
// uses scaled_int to scale its workload with -Dtekmerion.scale.
func (t Template) UsesScaledInt() bool {
	var vals func([]Value) bool
	vals = func(vs []Value) bool {
		for _, v := range vs {
			if v.ScaledInt != nil || (v.New != nil && vals(v.New.Args)) {
				return true
			}
		}
		return false
	}
	steps := func(st []Step) bool {
		for _, s := range st {
			if vals(s.Args) {
				return true
			}
		}
		return false
	}
	if vals(t.Setup.Args) || vals(t.Call.Args) || steps(t.Call.Then) {
		return true
	}
	for _, c := range t.Setup.Calls {
		if vals(c.Args) || steps(c.Then) {
			return true
		}
	}
	return false
}

// ArgIndices lists, sorted and de-duplicated, every case-argument index the
// template reads ({"arg":N} at any depth).
func (t Template) ArgIndices() []int {
	set := map[int]bool{}
	var vals func([]Value)
	vals = func(vs []Value) {
		for _, v := range vs {
			if v.Arg != nil {
				set[*v.Arg] = true
			}
			if v.New != nil {
				vals(v.New.Args)
			}
		}
	}
	vals(t.Setup.Args)
	vals(t.Call.Args)
	for _, st := range t.Call.Then {
		vals(st.Args)
	}
	for _, c := range t.Setup.Calls {
		vals(c.Args)
		for _, st := range c.Then {
			vals(st.Args)
		}
	}
	out := make([]int, 0, len(set))
	for i := range set {
		out = append(out, i)
	}
	sort.Ints(out)
	return out
}

var descriptorPattern = regexp.MustCompile(`^\(.*\).+$`)

// validate rejects a value token that sets no field or more than one.
func (v Value) validate() error {
	n := 0
	for _, set := range []bool{v.Ref != "", v.Arg != nil, v.String != nil, v.Int != nil, v.ScaledInt != nil, v.Bool != nil, v.Null, v.Identity != "", v.Field != "", v.New != nil, v.Recorder != ""} {
		if set {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("a value token sets exactly one of ref, arg, string, int, scaled_int, bool, null, identity, field, new or recorder")
	}
	switch {
	case v.Ref != "" && v.Ref != "dest" && v.Ref != "input" && v.Ref != "nonce" && v.Ref != "endpoint":
		return fmt.Errorf("ref must be dest, input, nonce or endpoint")
	case v.Arg != nil && (*v.Arg < 0 || *v.Arg > 15):
		return fmt.Errorf("arg index out of range")
	case v.ScaledInt != nil && (*v.ScaledInt < 1 || *v.ScaledInt > 1<<30):
		return fmt.Errorf("scaled_int base must be in [1, 2^30] so base*scale stays within int range")
	case v.Identity != "" && !fieldPattern.MatchString(v.Identity):
		return fmt.Errorf("identity must be interface#method")
	case v.Field != "" && !fieldPattern.MatchString(v.Field):
		return fmt.Errorf("field must be class#FIELD")
	case v.Recorder != "" && !fqnPattern.MatchString(v.Recorder):
		return fmt.Errorf("recorder %q is not a Java interface name", v.Recorder)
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
