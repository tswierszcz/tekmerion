package experiment

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

//go:embed sentinel/EvaluationSentinel.java
var evaluationSentinelSource []byte

// OracleInput is everything an oracle may read to decide its assertion. It is
// collected by trusted host code after the worker and all its descendants have
// exited; the harness report classifies exceptions only and never decides the
// assertion. Case/Tmp are the writable-directory listings; Output is the raw
// worker stdout (bounded by the sandbox); Files holds bounded promoted regular
// files written by the worker (keyed by worker-relative path such as
// "/case/jail/out.txt"); Secrets are the per-case values this oracle planted
// in Prepare and now searches for. OutputTruncated marks stdout that hit the
// capture bound, so an output-based oracle can refuse to decide.
type OracleInput struct {
	Case            *Listing
	Tmp             *Listing
	Harness         *HarnessReport
	Output          []byte
	OutputTruncated bool
	Files           map[string][]byte
	Connections     []LoopbackConnection
	Secrets         []string
}

// OraclePlan is an oracle's per-case contribution to the worker: extra
// read-only mounts, extra read-only classpath entries, extra harness arguments
// appended after the case arguments, an optional sandbox prelude/log path for
// loopback listeners, and the secrets it planted (handed back to Evaluate as
// OracleInput.Secrets). The filesystem-escape oracle contributes nothing, so
// its runs are unchanged.
type OraclePlan struct {
	Mounts    []sandbox.Mount
	Classpath []string
	// ClasspathFirst entries go ahead of the target's own classpath, so a
	// class or service they carry wins over one of the same name in the
	// target (the line-structure log-capture binding).
	ClasspathFirst []string
	Args           []string
	Secrets        []string
	Prelude        string
	LoopbackLog    string
	// Marker is the O5 structural-parse marker of this case, empty for other
	// oracles. The run substitutes it for MarkerPlaceholder in the case
	// arguments, so a spec writes a payload around a marker it cannot know.
	Marker string
	// Endpoint is the O3 loopback listener URL of this case, empty for other
	// oracles. The run substitutes it for EndpointPlaceholder in the case
	// arguments, so a spec can pass a benign URL on normal cases and the live
	// loopback endpoint on candidate/control cases through case argument 0.
	Endpoint string
}

// MarkerPlaceholder stands for the per-case O5 marker in experiment case
// arguments (W3-2). The spec records the placeholder; only the worker argv of
// one run carries the concrete marker, so each run and replay mints its own.
const MarkerPlaceholder = "{{marker}}"

// EndpointPlaceholder stands for the per-case O3 loopback listener URL in
// experiment case arguments. Only substituted for the loopback-listener oracle.
const EndpointPlaceholder = "{{endpoint}}"

// substituteMarker returns the case arguments with every MarkerPlaceholder
// replaced by marker. With no marker the arguments are returned unchanged.
func substituteMarker(args []string, marker string) []string {
	if marker == "" {
		return args
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, MarkerPlaceholder, marker)
	}
	return out
}

// SubstituteEndpoint returns the case arguments with every EndpointPlaceholder
// replaced by endpoint. With no endpoint the arguments are returned unchanged.
func SubstituteEndpoint(args []string, endpoint string) []string {
	if endpoint == "" {
		return args
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, EndpointPlaceholder, endpoint)
	}
	return out
}

// isStructuralOracle reports whether name is one of the O5 oracles, the only
// ones that plant a marker for MarkerPlaceholder.
func isStructuralOracle(name string) bool {
	return name == markupStructureOracle.name || name == lineStructureOracle.name || name == queryStructureOracle.name || name == filterStructureOracle.name || name == xpathStructureOracle.name || name == redirectTargetOracle.name
}

// Verdict is an oracle's decision about one case: whether the security
// property held, the concrete evidence of a violation, and the prose the run
// records for each assertion-derived outcome. The generic worker-failure
// outcomes (timeout, signal, non-zero exit, unparsable report) are decided by
// the run, not the oracle, so an oracle never has to reason about them.
type Verdict struct {
	Assertion       string   // "held", "violated" or "not_evaluated"
	Violations      []string // concrete evidence of a violation (empty when held)
	HeldReason      string   // recorded when the outcome is property_held
	ViolatedReason  string   // recorded when the outcome is property_violated
	ExceptionReason string   // recorded when the target raised and the assertion held
}

// Oracle decides, from post-exit observations, whether a case violated the
// security property. One oracle family serves many properties; a property names
// its oracle in the catalogue (`oracle`), and a spec may pin the same name.
type Oracle interface {
	Name() string
	// Prepare plants this oracle's per-case evidence under dir (a fresh scratch
	// directory for the case) and returns the mounts, arguments and secrets the
	// run must apply. It runs before the worker starts.
	Prepare(c Case, dir string) (OraclePlan, error)
	Evaluate(obs OracleInput) Verdict
}

// OracleFor returns the host-evaluated Oracle implementation for name.
func OracleFor(name string) (Oracle, error) { return selectOracle(name) }

// selectOracle maps an oracle name to its implementation. Ships O1
// (filesystem-escape), O2 (canary-disclosure), O3 (loopback-listener), O4
// (evaluation-sentinel), O5 structural parse (markup-structure,
// line-structure, query-structure, filter-structure, xpath-structure, redirect-target), O6 (forgery-acceptance, TLS server
// certificates and signed tokens; credential-acceptance, forged credentials)
// O7 (bounded-measurement) and O8 (crypto-output, observable crypto misuse).
func selectOracle(name string) (Oracle, error) {
	switch name {
	case "filesystem-escape":
		return filesystemEscapeOracle{}, nil
	case "canary-disclosure":
		return canaryDisclosureOracle{}, nil
	case "loopback-listener":
		return loopbackListenerOracle{}, nil
	case "evaluation-sentinel":
		return evaluationSentinelOracle{}, nil
	case "forgery-acceptance":
		return forgeryAcceptanceOracle{}, nil
	case "credential-acceptance":
		return credentialAcceptanceOracle{}, nil
	case "bounded-measurement":
		return boundedMeasurementOracle{}, nil
	case "object-exposure":
		return objectExposureOracle{}, nil
	case "crypto-output":
		return cryptoOutputOracle{}, nil
	case markupStructureOracle.name:
		return markupStructureOracle, nil
	case lineStructureOracle.name:
		return lineStructureOracle, nil
	case queryStructureOracle.name:
		return queryStructureOracle, nil
	case filterStructureOracle.name:
		return filterStructureOracle, nil
	case xpathStructureOracle.name:
		return xpathStructureOracle, nil
	case redirectTargetOracle.name:
		return redirectTargetOracle, nil
	case "":
		return nil, fmt.Errorf("no oracle named")
	default:
		return nil, fmt.Errorf("oracle %q is not implemented", name)
	}
}

// OracleImplemented reports whether an experiment can evaluate the named
// oracle. A property whose oracle is not implemented has dark coverage: no
// experiment can observe its effect.
func OracleImplemented(name string) bool {
	_, err := selectOracle(name)
	return err == nil
}

func invokedException(obs OracleInput) (string, string) {
	if obs.Harness != nil {
		return obs.Harness.Invoked, obs.Harness.Exception
	}
	return "", ""
}

// filesystemEscapeOracle (O1) holds when nothing exists outside the confinement
// directory in the worker's only writable locations (/case and /tmp). It is the
// original and only behaviour of the experiment runner before OW-1; the wording
// is preserved verbatim so reports do not change.
type filesystemEscapeOracle struct{}

func (filesystemEscapeOracle) Name() string { return "filesystem-escape" }

// Prepare contributes nothing: O1 reads only the writable-directory listings,
// so a filesystem-escape run is identical to the pre-OW-1 behaviour.
func (filesystemEscapeOracle) Prepare(Case, string) (OraclePlan, error) {
	return OraclePlan{}, nil
}

func (filesystemEscapeOracle) Evaluate(obs OracleInput) Verdict {
	a := Verdict{Assertion: "held", Violations: []string{}}
	invoked, exception := invokedException(obs)
	a.HeldReason = "no entry outside the confinement directory after calling " + invoked
	a.ViolatedReason = "entries created outside the confinement directory after calling " + invoked
	a.ExceptionReason = "target raised " + exception + "; no entry outside the confinement directory in /case or /tmp"

	if obs.Case != nil {
		for _, e := range obs.Case.Entries {
			if e.Path != "jail" && !strings.HasPrefix(e.Path, "jail/") {
				a.Violations = append(a.Violations, "/case/"+e.Path)
			}
		}
	}
	if obs.Tmp != nil {
		for _, e := range obs.Tmp.Entries {
			a.Violations = append(a.Violations, "/tmp/"+e.Path)
		}
	}
	sort.Strings(a.Violations)
	if len(a.Violations) > 0 {
		a.Assertion = "violated"
	}
	if (obs.Case != nil && obs.Case.Truncated) || (obs.Tmp != nil && obs.Tmp.Truncated) {
		a.Assertion = "not_evaluated"
	}
	return a
}

// canaryDisclosureOracle (O2) detects an information-disclosure effect: a
// read-confinement or SSRF-adjacent read that returns host content the API must
// not expose. Prepare writes a random canary file and mounts it read-only at a
// path outside the confinement directory; the property is violated when the
// canary's bytes appear in the worker's output (raw or base64-encoded), meaning
// the target read and disclosed a file it was given no legitimate handle to.
// The harness is expected to print whatever the API returned to stdout before
// its JSON report line. The canary is never named to the harness, so only an
// actual over-broad read can surface it.
type canaryDisclosureOracle struct{}

func (canaryDisclosureOracle) Name() string { return "canary-disclosure" }

// canaryMount is where the secret file is exposed, outside /case and /tmp so it
// is never a legitimate output location.
const canaryMount = "/canary/secret"

func (canaryDisclosureOracle) Prepare(_ Case, dir string) (OraclePlan, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return OraclePlan{}, err
	}
	secret := "TEKMERION-CANARY-" + base64.RawURLEncoding.EncodeToString(b)
	host := filepath.Join(dir, "canary-secret")
	if err := os.WriteFile(host, []byte(secret), 0o400); err != nil {
		return OraclePlan{}, err
	}
	return OraclePlan{
		Mounts:  []sandbox.Mount{{Host: host, Path: canaryMount}},
		Secrets: []string{secret},
	}, nil
}

func (canaryDisclosureOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "the planted canary did not appear in the worker output or promoted files after calling " + invoked
	v.ViolatedReason = "the planted canary file content appeared in the worker output or a promoted file after calling " + invoked + ", so the target disclosed a file it was given no handle to"
	v.ExceptionReason = "target raised " + exception + "; the planted canary did not appear in the worker output or promoted files"

	paths := make([]string, 0, len(obs.Files))
	for p := range obs.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, secret := range obs.Secrets {
		forms := disclosureForms(secret)
		for _, form := range forms {
			if len(obs.Output) > 0 && bytesContains(obs.Output, form) {
				v.Violations = append(v.Violations, "canary disclosed in worker output")
				break
			}
		}
		for _, p := range paths {
			data := obs.Files[p]
			for _, form := range forms {
				if len(data) > 0 && bytesContains(data, form) {
					v.Violations = append(v.Violations, "canary disclosed in worker file "+p)
					break
				}
			}
		}
	}
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
		return v
	}
	truncated := obs.OutputTruncated || (obs.Case != nil && obs.Case.Truncated) || (obs.Tmp != nil && obs.Tmp.Truncated)
	if truncated {
		v.Assertion = "not_evaluated"
	}
	return v
}

// disclosureForms are the encodings a disclosed secret may take in output: the
// raw bytes, the common base64 variants, and URL-encoded forms an API or XML
// serializer might apply to file content.
func disclosureForms(secret string) [][]byte {
	raw := []byte(secret)
	seen := map[string]bool{}
	out := [][]byte{}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, []byte(s))
		}
	}
	add(secret)
	add(base64.StdEncoding.EncodeToString(raw))
	add(base64.RawStdEncoding.EncodeToString(raw))
	add(base64.URLEncoding.EncodeToString(raw))
	add(url.QueryEscape(secret))
	add(url.PathEscape(secret))
	return out
}

func bytesContains(haystack, needle []byte) bool {
	return len(needle) > 0 && strings.Contains(string(haystack), string(needle))
}

// evaluationSentinelOracle (O4) detects an evaluation effect: deserialization
// of a gadget, or expression/template evaluation of attacker-influenced input.
// Prepare mints a random integer N, stages the tekmerion.sentinel.EvaluationSentinel
// helper class (compiled onto /sentinel when javac is available, or as source
// under /harness/tekmerion/sentinel for JDK 22+ multi-file source launch), and
// passes N to the harness; the harness drives the API with a payload that, only
// if the target evaluates or deserializes it, triggers the sentinel — writing a
// marker file named with N into /case and printing N*7. The property is violated
// when either signal appears: a marker entry carrying N, or the product N*7 in
// the output. A bare filesystem write is not enough — the marker name must carry
// the minted N, so unrelated writes do not trip it.
type evaluationSentinelOracle struct{}

func (evaluationSentinelOracle) Name() string { return "evaluation-sentinel" }

const sentinelMount = "/sentinel"

func (evaluationSentinelOracle) Prepare(_ Case, dir string) (OraclePlan, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<52))
	if err != nil {
		return OraclePlan{}, err
	}
	nonce := n.String()
	marker := "sentinel-" + nonce
	product := new(big.Int).Mul(n, big.NewInt(7)).String()

	plan := OraclePlan{
		Args:    []string{nonce},
		Secrets: []string{marker, product},
	}
	srcDir := filepath.Join(dir, "sentinel-src", "tekmerion", "sentinel")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		return OraclePlan{}, err
	}
	srcPath := filepath.Join(srcDir, "EvaluationSentinel.java")
	if err := os.WriteFile(srcPath, evaluationSentinelSource, 0o444); err != nil {
		return OraclePlan{}, err
	}
	if err := compileSentinel(srcPath, filepath.Join(dir, "sentinel-classes")); err == nil {
		clsDir := filepath.Join(dir, "sentinel-classes")
		plan.Mounts = append(plan.Mounts, sandbox.Mount{Host: clsDir, Path: sentinelMount})
		plan.Classpath = append(plan.Classpath, sentinelMount)
	} else {
		plan.Mounts = append(plan.Mounts, sandbox.Mount{Host: srcPath, Path: "/harness/tekmerion/sentinel/EvaluationSentinel.java"})
	}
	return plan, nil
}

// compileSentinel compiles EvaluationSentinel.java into clsDir so compiled
// target JARs on the system classpath (such as ObjectInputStream.resolveClass)
// can load tekmerion.sentinel.EvaluationSentinel.
func compileSentinel(srcPath, clsDir string) error {
	if err := os.MkdirAll(clsDir, 0o700); err != nil {
		return err
	}
	if err := runJavac("-d", clsDir, srcPath); err != nil {
		return fmt.Errorf("compile evaluation sentinel: %w", err)
	}
	return nil
}

// runJavac runs the host Java compiler with args. It tries javac first, then
// `java -m jdk.compiler/com.sun.tools.javac.Main` for Debian/modular JDKs that
// ship jdk.compiler without a javac wrapper on PATH.
func runJavac(args ...string) error {
	var cmd *exec.Cmd
	if javac, err := exec.LookPath("javac"); err == nil {
		cmd = exec.Command(javac, args...)
	} else if java, err := exec.LookPath("java"); err == nil {
		cmd = exec.Command(java, append([]string{"-m", "jdk.compiler/com.sun.tools.javac.Main"}, args...)...)
	} else {
		return fmt.Errorf("no javac or java available")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (evaluationSentinelOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "the evaluation sentinel was not triggered after calling " + invoked
	v.ViolatedReason = "the evaluation sentinel fired after calling " + invoked + ", so the target evaluated attacker-controlled input"
	v.ExceptionReason = "target raised " + exception + "; the evaluation sentinel was not triggered"

	marker, product := "", ""
	if len(obs.Secrets) == 2 {
		marker, product = obs.Secrets[0], obs.Secrets[1]
	}
	for _, l := range []*Listing{obs.Case, obs.Tmp} {
		if l == nil {
			continue
		}
		for _, e := range l.Entries {
			if marker != "" && strings.Contains(e.Path, marker) {
				v.Violations = append(v.Violations, "sentinel marker "+e.Path)
			}
		}
	}
	if product != "" && len(obs.Output) > 0 && bytesContains(obs.Output, []byte(product)) {
		v.Violations = append(v.Violations, "sentinel evaluated value in worker output")
	}
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
		return v
	}
	truncated := obs.OutputTruncated || (obs.Case != nil && obs.Case.Truncated) || (obs.Tmp != nil && obs.Tmp.Truncated)
	if truncated {
		v.Assertion = "not_evaluated"
	}
	return v
}
