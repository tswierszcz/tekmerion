package experiment

import "testing"

// TestObjectExposureOracle: the O9 oracle holds when a lower-trust property
// path resolves to an ordinary data type and violates when it reaches a
// runtime internal (Class, ClassLoader and the like), whatever Java form the
// harness prints the type in.
func TestObjectExposureOracle(t *testing.T) {
	o := objectExposureOracle{}
	report := func(out string) OracleInput {
		return OracleInput{Harness: &HarnessReport{Invoked: "getProperty"}, Output: []byte(out)}
	}
	cases := []struct {
		name    string
		out     string
		trunc   bool
		violate bool
	}{
		{"string property", "java.lang.String\n", false, false},
		{"own bean", "com.example.app.Account\n", false, false},
		{"integer boxed", "java.lang.Integer\n", false, false},
		{"declaredClass reached", "java.lang.Class\n", false, true},
		{"classloader bare", "jdk.internal.loader.ClassLoaders$AppClassLoader\n", false, true},
		{"classloader toString", "jdk.internal.loader.ClassLoaders$AppClassLoader@1b6d3586\n", false, true},
		{"class toString form", "class org.apache.commons.beanutils.bugs.TestEnum\n", false, false},
		{"protection domain", "java.security.ProtectionDomain\n", false, true},
		{"thread reached", "java.lang.Thread\n", false, true},
		{"custom loader subtype", "org.apache.catalina.loader.WebappClassLoader\n", false, true},
		{"nothing printed (fixed suppresses)", "", false, false},
		{"amid log noise", "INFO starting\njava.lang.ClassLoader\nDEBUG done\n", false, true},
		{"truncated", "java.lang.ClassLoader\n", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := report(c.out)
			in.OutputTruncated = c.trunc
			v := o.Evaluate(in)
			if c.trunc {
				if v.Assertion != "not_evaluated" {
					t.Fatalf("truncated output must be not_evaluated, got %s", v.Assertion)
				}
				return
			}
			got := v.Assertion == "violated"
			if got != c.violate {
				t.Fatalf("assertion %s (violations %v), want violate=%v", v.Assertion, v.Violations, c.violate)
			}
		})
	}
}
