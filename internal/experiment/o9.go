package experiment

import (
	"sort"
	"strings"
)

// o9Internals are the runtime-internal types a JavaBean data property must
// never resolve to. Reaching any of them from a lower-trust property path is
// the breach: the classic one (CWE-470/913, Struts/Spring4Shell and Commons
// BeanUtils CVE-2025-48734) is the enum's declaredClass → ClassLoader, from
// which an attacker reaches code loading. The check is by runtime class name:
// an exact or nested match, or any ClassLoader subtype (simple name ends in
// ClassLoader).
var o9Internals = []string{
	"java.lang.Class",
	"java.lang.ClassLoader",
	"java.security.ProtectionDomain",
	"java.lang.Module",
	"java.lang.Runtime",
	"java.lang.ProcessBuilder",
	"java.lang.Thread",
	"java.lang.ThreadGroup",
	"java.lang.invoke.MethodHandles",
}

// objectExposureOracle (O9) decides property-path reflection: whether a
// lower-trust property path (or populate/BeanUtils copy) resolved to a
// runtime-internal object instead of one of the bean's intended data
// properties. It plants nothing; the hand-written harness ends its call
// chain with `.getClass().getName()` and print_result, so the worker prints
// the resolved object's runtime class name, and the oracle decides on that
// name. An ordinary data property resolves to an application or java.lang
// data type and holds; declaredClass/classLoader and the like resolve to an
// internal and violate. (A library that writes to stdout cannot force a
// verdict: only a line naming one of these specific runtime types counts,
// and these are not ordinary log output.)
type objectExposureOracle struct{}

func (objectExposureOracle) Name() string { return "object-exposure" }

func (objectExposureOracle) Prepare(_ Case, _ string) (OraclePlan, error) {
	return OraclePlan{}, nil
}

// typeToken normalises one printed line to a candidate class name: it drops a
// leading "class "/"interface " (Class.toString), takes the first
// whitespace-separated token, and strips a trailing "@hex" identity hash
// (Object.toString). An empty string means the line named no type.
func typeToken(line string) string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "class ")
	line = strings.TrimPrefix(line, "interface ")
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		line = line[:i]
	}
	if i := strings.IndexByte(line, '@'); i >= 0 {
		line = line[:i]
	}
	return line
}

// internalReached reports whether a runtime class name names a runtime
// internal: any ClassLoader subtype, or an exact or nested match of a
// forbidden type.
func internalReached(name string) (string, bool) {
	if name == "" {
		return "", false
	}
	simple := name
	if i := strings.LastIndexByte(simple, '.'); i >= 0 {
		simple = simple[i+1:]
	}
	if n := simple; strings.HasSuffix(n, "ClassLoader") {
		return "java.lang.ClassLoader", true
	}
	for _, t := range o9Internals {
		if name == t || strings.HasPrefix(name, t+"$") {
			return t, true
		}
	}
	return "", false
}

func (objectExposureOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "the property path resolved to an ordinary data property after calling " + invoked
	v.ViolatedReason = "the property path reached a runtime-internal object after calling " + invoked + ", escaping the bean's data properties"
	v.ExceptionReason = "target raised " + exception + "; no runtime-internal object was resolved"

	if obs.OutputTruncated {
		v.Assertion = "not_evaluated"
		return v
	}
	for _, line := range strings.Split(string(obs.Output), "\n") {
		if kind, bad := internalReached(typeToken(line)); bad {
			v.Violations = append(v.Violations, "property path resolved to "+typeToken(line)+" (a "+kind+")")
		}
	}
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
	}
	return v
}
