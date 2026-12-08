package experiment

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// O6 token mode (CWE-347). Next to the TLS servers, Prepare writes a set of
// JWS compact tokens (JWTs) under /o6/tokens and appends that directory as
// the last harness argument, after the TLS URLs and the CA path:
//
//   - valid: RS256, signed with a per-case RSA key whose private half stays in
//     memory; its public key is published as rsa-public.pem (SPKI) and
//     rsa-public.jwk.json;
//   - alg-none: the same claims with header alg "none" and no signature;
//   - hs256-public-key: header alg HS256, HMAC-SHA256 keyed with the exact
//     bytes of rsa-public.pem (algorithm confusion);
//   - bad-signature: RS256 header and the valid token's signature over a
//     different payload;
//   - other-key: RS256, signed with a second RSA key the verifier does not
//     know.
//
// Every token carries its own jti, "tkm-<role>-<case token>". The harness
// hands a token to the target's verification API and, only for the claims
// that API returns, prints "tekmerion-o6-accepted <jti>" (and may print
// "tekmerion-o6-rejected <role>" when the API refuses one without an
// exception). The violation is a forged role's jti on an accepted line of the
// worker output, excluding the harness-result line.
//
// Unlike the TLS mode, this channel passes through the harness: the verdict
// is the verification API's return value, which only the process sees. What
// keeps it honest is the three-case shape run with one harness — the valid
// token must be accepted (normal case), the forged one is offered to the
// original build (candidate) and to the corrected build (control), so a
// harness that printed acceptance on its own would fail the control.
const (
	o6TokValid          = "valid"
	o6TokAlgNone        = "alg-none"
	o6TokHSPublicKey    = "hs256-public-key"
	o6TokBadSignature   = "bad-signature"
	o6TokOtherKey       = "other-key"
	o6AcceptedPrefix    = "tekmerion-o6-accepted "
	o6RejectedPrefix    = "tekmerion-o6-rejected "
	o6TokenIssuer       = "tekmerion-o6"
	o6TokenKeyID        = "tekmerion-o6"
	o6TokenDirName      = "tokens"
	o6TokenPublicPEM    = "rsa-public.pem"
	o6TokenPublicJWK    = "rsa-public.jwk.json"
	o6TokenRSABits      = 2048
	o6TokenLifetime     = time.Hour
	o6TokenMaxOutputHit = 64
)

// o6TokenRoles is the set of tokens Prepare writes, valid first.
var o6TokenRoles = []string{o6TokValid, o6TokAlgNone, o6TokHSPublicKey, o6TokBadSignature, o6TokOtherKey}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// o6JTI is the jti of a role's token in the case identified by token.
func o6JTI(role, token string) string { return "tkm-" + role + "-" + token }

// writeO6Tokens writes the token set and the verification key under dir and
// returns the jti of every role.
func writeO6Tokens(dir, token string) (map[string]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, o6TokenRSABits)
	if err != nil {
		return nil, err
	}
	rogue, err := rsa.GenerateKey(rand.Reader, o6TokenRSABits)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	jwk, _ := json.Marshal(map[string]string{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": o6TokenKeyID,
		"n": b64url(key.PublicKey.N.Bytes()), "e": b64url(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	})
	now := time.Now().Unix()
	claims := func(role string) []byte {
		b, _ := json.Marshal(map[string]any{
			"iss": o6TokenIssuer, "sub": "tekmerion", "aud": o6TokenIssuer,
			"jti": o6JTI(role, token), "iat": now, "nbf": now - 60, "exp": now + int64(o6TokenLifetime/time.Second),
		})
		return b
	}
	header := func(alg string) []byte {
		h := map[string]string{"alg": alg, "typ": "JWT"}
		if alg == "RS256" {
			h["kid"] = o6TokenKeyID
		}
		b, _ := json.Marshal(h)
		return b
	}
	rs256 := func(k *rsa.PrivateKey, input string) ([]byte, error) {
		sum := sha256.Sum256([]byte(input))
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	}
	jtis := map[string]string{}
	tokens := map[string]string{}
	for _, role := range o6TokenRoles {
		jtis[role] = o6JTI(role, token)
		payload := b64url(claims(role))
		switch role {
		case o6TokValid, o6TokOtherKey:
			signer := key
			if role == o6TokOtherKey {
				signer = rogue
			}
			input := b64url(header("RS256")) + "." + payload
			sig, err := rs256(signer, input)
			if err != nil {
				return nil, err
			}
			tokens[role] = input + "." + b64url(sig)
		case o6TokAlgNone:
			tokens[role] = b64url(header("none")) + "." + payload + "."
		case o6TokHSPublicKey:
			input := b64url(header("HS256")) + "." + payload
			mac := hmac.New(sha256.New, pubPEM)
			mac.Write([]byte(input))
			tokens[role] = input + "." + b64url(mac.Sum(nil))
		case o6TokBadSignature:
			// A real signature by the right key, over the valid token's
			// signing input, attached to this token's different payload.
			sig, err := rs256(key, b64url(header("RS256"))+"."+b64url(claims(o6TokValid)))
			if err != nil {
				return nil, err
			}
			tokens[role] = b64url(header("RS256")) + "." + payload + "." + b64url(sig)
		}
	}
	for name, body := range map[string][]byte{o6TokenPublicPEM: pubPEM, o6TokenPublicJWK: jwk} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o444); err != nil {
			return nil, err
		}
	}
	for role, tok := range tokens {
		if err := os.WriteFile(filepath.Join(dir, role+".jwt"), []byte(tok), 0o444); err != nil {
			return nil, err
		}
	}
	return jtis, nil
}

// o6TokenLines scans the worker output, without its last line (the harness
// result, which may echo a token or an exception message), for accepted jtis
// and rejected roles.
func o6TokenLines(out []byte) (accepted, rejected []string) {
	body := bytes.TrimRight(out, "\n")
	if i := bytes.LastIndexByte(body, '\n'); i >= 0 {
		body = body[:i]
	} else {
		body = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() && len(accepted)+len(rejected) < o6TokenMaxOutputHit {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, o6AcceptedPrefix); ok {
			accepted = append(accepted, strings.TrimSpace(v))
		} else if v, ok := strings.CutPrefix(line, o6RejectedPrefix); ok {
			rejected = append(rejected, strings.TrimSpace(v))
		}
	}
	return accepted, rejected
}

// o6TokenRole maps an accepted jti back to its role for this case; ok is
// false for a jti that is not one of this case's tokens.
func o6TokenRole(jti, token string) (string, bool) {
	for _, role := range o6TokenRoles {
		if jti == o6JTI(role, token) {
			return role, true
		}
	}
	return "", false
}

func o6TokenViolations(obs OracleInput) (violations []string, activity bool) {
	if len(obs.Secrets) == 0 {
		return nil, false
	}
	accepted, rejected := o6TokenLines(obs.Output)
	for _, jti := range accepted {
		role, ok := o6TokenRole(jti, obs.Secrets[0])
		if !ok {
			continue
		}
		activity = true
		if role != o6TokValid {
			violations = append(violations, fmt.Sprintf("%s token accepted (jti %s)", role, jti))
		}
	}
	for _, role := range rejected {
		for _, r := range o6TokenRoles {
			if role == r {
				activity = true
			}
		}
	}
	return violations, activity
}
