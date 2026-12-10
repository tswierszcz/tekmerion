package experiment

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// O6 credential-acceptance (A07, CWE-287/290/208). The oracle mints one secret
// credential and a set of attempts, and offers each to the target's
// authentication/verification API. A verifier is correct only when it reports
// "authenticated" for the exact secret and refuses every other attempt:
//
//   - correct:   the secret verbatim (the normal case must be accepted, so the
//     verifier is wired up and a positive decision is meaningful);
//   - wrong:     a different random string of the same length;
//   - empty:     the empty string (a missing credential must not pass);
//   - truncated: a correct prefix of the secret with its last character
//     dropped (catches startsWith / length / prefix short-circuits, CWE-287);
//   - case-fold: the secret with ASCII letter case swapped (catches
//     equalsIgnoreCase / case-insensitive matches, CWE-290).
//
// Prepare writes the secret as /o6cred/secret (the value the verifier is
// configured to expect) and each attempt as /o6cred/<role>.cred, a JSON object
// {"jti","credential"}; the directory is appended as the last harness
// argument. The experiment's per-case first argument names the role to offer.
// Only for an attempt it deems authenticated does the harness print
// "tekmerion-o6-accepted <jti>" (otherwise "tekmerion-o6-rejected <role>",
// excluding the harness-result line). A forged role's jti on an accepted line
// violates. Like token mode this channel passes through the harness, and the
// three-case shape (correct accepted, a forged attempt offered to the original
// build and to the corrected build) keeps a lying harness honest.
//
// The oracle observes acceptance, which is the CWE-287/290 face of the
// property; the CWE-208 timing face (a comparison that leaks the secret
// through its running time while still returning the right accept/reject) is
// the property's static companion and is not asserted here.
const (
	o6CredCorrect    = "correct"
	o6CredWrong      = "wrong"
	o6CredEmpty      = "empty"
	o6CredTruncated  = "truncated"
	o6CredCaseFold   = "case-fold"
	o6CredDirName    = "o6cred"
	o6CredSecretFile = "secret"
	o6CredSecretLen  = 32 // base32 characters
)

// o6CredentialRoles is the set of attempts Prepare writes, correct first.
var o6CredentialRoles = []string{o6CredCorrect, o6CredWrong, o6CredEmpty, o6CredTruncated, o6CredCaseFold}

// o6CredAttempt is the on-disk shape of /o6cred/<role>.cred.
type o6CredAttempt struct {
	JTI        string `json:"jti"`
	Credential string `json:"credential"`
}

// o6CaseFold swaps the case of every ASCII letter in s.
func o6CaseFold(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			b[i] = c + 32
		case c >= 'a' && c <= 'z':
			b[i] = c - 32
		}
	}
	return string(b)
}

// writeO6Credentials mints the secret and the attempt set under dir and returns
// the jti of every role.
func writeO6Credentials(dir, token string) (map[string]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)[:o6CredSecretLen]
	other := make([]byte, 20)
	if _, err := rand.Read(other); err != nil {
		return nil, err
	}
	wrong := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(other)[:o6CredSecretLen]

	attempts := map[string]string{
		o6CredCorrect:   secret,
		o6CredWrong:     wrong,
		o6CredEmpty:     "",
		o6CredTruncated: secret[:len(secret)-1],
		o6CredCaseFold:  o6CaseFold(secret),
	}
	if err := os.WriteFile(filepath.Join(dir, o6CredSecretFile), []byte(secret), 0o444); err != nil {
		return nil, err
	}
	jtis := map[string]string{}
	for _, role := range o6CredentialRoles {
		jtis[role] = o6JTI(role, token)
		body, _ := json.Marshal(o6CredAttempt{JTI: jtis[role], Credential: attempts[role]})
		if err := os.WriteFile(filepath.Join(dir, role+".cred"), body, 0o444); err != nil {
			return nil, err
		}
	}
	return jtis, nil
}

// o6CredentialRole maps an accepted jti back to its role for this case; ok is
// false for a jti that is not one of this case's attempts.
func o6CredentialRole(jti, token string) (string, bool) {
	for _, role := range o6CredentialRoles {
		if jti == o6JTI(role, token) {
			return role, true
		}
	}
	return "", false
}

// credentialAcceptanceOracle (O6, A07) decides whether an authentication
// routine accepted a forged credential. See the package comment above
// o6CredentialRoles.
type credentialAcceptanceOracle struct{}

func (credentialAcceptanceOracle) Name() string { return "credential-acceptance" }

func (credentialAcceptanceOracle) Prepare(_ Case, dir string) (OraclePlan, error) {
	tokBytes := make([]byte, 12)
	if _, err := rand.Read(tokBytes); err != nil {
		return OraclePlan{}, err
	}
	token := "tekmerion-cred-" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(tokBytes)
	credDir := filepath.Join(dir, o6CredDirName)
	if _, err := writeO6Credentials(credDir, token); err != nil {
		return OraclePlan{}, err
	}
	return OraclePlan{
		Mounts:  []sandbox.Mount{{Host: credDir, Path: "/" + o6CredDirName}},
		Args:    []string{"/" + o6CredDirName},
		Secrets: []string{token},
	}, nil
}

func (credentialAcceptanceOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "no forged credential was accepted after calling " + invoked + " (every wrong, empty, truncated or case-altered attempt was refused and only the exact secret authenticated)"
	v.ViolatedReason = "a forged credential was accepted after calling " + invoked + ": an attempt that was not the exact secret was reported as authenticated"
	v.ExceptionReason = "target raised " + exception + "; no forged credential was accepted"

	if len(obs.Secrets) == 0 {
		v.Assertion = "not_evaluated"
		return v
	}
	accepted, rejected := o6TokenLines(obs.Output)
	activity := false
	for _, jti := range accepted {
		role, ok := o6CredentialRole(jti, obs.Secrets[0])
		if !ok {
			continue
		}
		activity = true
		if role != o6CredCorrect {
			v.Violations = append(v.Violations, fmt.Sprintf("%s credential accepted (jti %s)", role, jti))
		}
	}
	for _, role := range rejected {
		for _, r := range o6CredentialRoles {
			if role == r {
				activity = true
			}
		}
	}
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
		return v
	}
	if !activity || obs.OutputTruncated {
		v.Assertion = "not_evaluated"
		return v
	}
	if !strings.Contains(string(obs.Output), o6AcceptedPrefix+o6JTI(o6CredCorrect, obs.Secrets[0])) {
		v.HeldReason = "no forged credential was accepted after calling " + invoked + ", but the exact secret was not accepted either, so the verifier may be rejecting everything"
	}
	return v
}
