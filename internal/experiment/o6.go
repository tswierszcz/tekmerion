package experiment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// O6 forgery acceptance, TLS mode (W3-4). The oracle stands up three TLS
// servers on 127.0.0.1 inside the worker's private network namespace, each
// presenting a different server certificate:
//
//   - trusted: a certificate for 127.0.0.1/localhost issued by a per-case
//     test CA whose certificate the harness receives (so a correct client can
//     complete a real TLS exchange and the normal case is meaningful);
//   - untrusted-issuer: a certificate for 127.0.0.1/localhost issued by a
//     rogue CA with the same subject name as the test CA but its own key — a
//     forged chain (CWE-295);
//   - wrong-host: a certificate issued by the trusted test CA for a different
//     host name only, so it is valid for someone else (CWE-297).
//
// A forged certificate is accepted when the client completes the TLS
// handshake with a forged server AND sends application data over it: it went
// on to use the session (a client that completes the handshake but checks the
// host name afterwards and closes without sending holds). The servers' log,
// read by trusted host code after the worker exits, decides; the harness
// report only classifies exceptions. No private key of either CA is written
// anywhere, so nothing in the worker can mint further certificates.
//
// Token mode (CWE-347, o6_token.go) runs alongside: Prepare also writes a
// signed-token set under /o6/tokens and appends that directory as the last
// harness argument. Evaluate joins both channels: a forged TLS server that
// received application data, or a forged token reported accepted, violates.
const (
	o6RoleTrusted         = "trusted"
	o6RoleUntrustedIssuer = "untrusted-issuer"
	o6RoleWrongHost       = "wrong-host"
)

// o6Roles is the order of the servers and of the URLs appended to the
// harness arguments (followed by the trusted CA certificate path and the
// token directory).
var o6Roles = []string{o6RoleTrusted, o6RoleUntrustedIssuer, o6RoleWrongHost}

// o6ServerScript serves each role on its own 127.0.0.1 port with Python's
// ssl module and logs every connection as JSONL: the role, whether the TLS
// handshake was accepted or rejected (with the error), and the first line of
// any application data. It exits on SIGTERM.
const o6ServerScript = `import json, select, signal, socket, ssl, sys, threading

log_path, ready_path = sys.argv[1], sys.argv[2]
stop = threading.Event()
lock = threading.Lock()

def on_term(*_):
    stop.set()

signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)

def log(rec):
    with lock:
        with open(log_path, "a", encoding="utf-8") as lf:
            lf.write(json.dumps(rec) + "\n")
            lf.flush()

servers = {}
for spec in sys.argv[3:]:
    role, port, cert, key = spec.split(",", 3)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", int(port)))
    srv.listen(16)
    servers[srv] = (role, ctx)

with open(ready_path, "w") as rf:
    rf.write("ready\n")

def handle(role, ctx, conn, addr):
    remote = "%s:%d" % (addr[0], addr[1])
    conn.settimeout(3.0)
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
    except (ssl.SSLError, OSError) as e:
        log({"remote": remote, "role": role, "tls": ("rejected: " + str(e))[:200], "request": "", "bytes": 0})
        try:
            conn.close()
        except OSError:
            pass
        return
    data = b""
    try:
        data = tls.recv(512)
    except (ssl.SSLError, OSError):
        pass
    first = data.split(b"\n", 1)[0].decode("utf-8", "replace").strip()[:256]
    log({"remote": remote, "role": role, "tls": "accepted", "request": first, "bytes": len(data)})
    try:
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    except (ssl.SSLError, OSError):
        pass
    try:
        tls.close()
    except OSError:
        pass

workers = []
while not stop.is_set():
    try:
        ready, _, _ = select.select(list(servers), [], [], 0.1)
    except (OSError, ValueError):
        break
    for srv in ready:
        try:
            conn, addr = srv.accept()
        except OSError:
            continue
        role, ctx = servers[srv]
        t = threading.Thread(target=handle, args=(role, ctx, conn, addr), daemon=True)
        t.start()
        workers.append(t)
for t in workers:
    t.join(2.0)
for srv in servers:
    srv.close()
`

// forgeryAcceptanceOracle (O6) decides whether a client accepted a forged TLS
// server certificate. See the package comment above o6Roles.
type forgeryAcceptanceOracle struct{}

func (forgeryAcceptanceOracle) Name() string { return "forgery-acceptance" }

// o6Material is the per-case certificate set: PEM files under dir.
type o6Material struct {
	caCert string            // trusted test CA certificate (PEM)
	certs  map[string]string // role -> server certificate chain (PEM)
	keys   map[string]string // role -> server private key (PEM)
}

func (forgeryAcceptanceOracle) Prepare(_ Case, dir string) (OraclePlan, error) {
	tokBytes := make([]byte, 12)
	if _, err := rand.Read(tokBytes); err != nil {
		return OraclePlan{}, err
	}
	token := "tekmerion-forgery-" + hex.EncodeToString(tokBytes)
	o6Dir := filepath.Join(dir, "o6")
	logDir := filepath.Join(dir, "o6log")
	for _, d := range []string{o6Dir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return OraclePlan{}, err
		}
	}
	mat, err := writeO6Material(o6Dir, token)
	if err != nil {
		return OraclePlan{}, err
	}
	if err := os.WriteFile(filepath.Join(o6Dir, "server.py"), []byte(o6ServerScript), 0o444); err != nil {
		return OraclePlan{}, err
	}
	ports, err := o6Ports(len(o6Roles))
	if err != nil {
		return OraclePlan{}, err
	}
	urls := []string{}
	for i, role := range o6Roles {
		urls = append(urls, fmt.Sprintf("https://127.0.0.1:%d/%s/%s", ports[i], token, role))
	}
	args := o6ServerSpecs("/o6", ports)
	prelude := fmt.Sprintf(
		`python3 /o6/server.py /o6log/connections.jsonl /o6log/ready %s >/dev/null 2>&1 & _o6pid=$!; _i=0; while [ ! -f /o6log/ready ] && [ $_i -lt 100 ]; do sleep 0.05; _i=$((_i+1)); done; "$@"; _rc=$?; kill $_o6pid 2>/dev/null; wait $_o6pid 2>/dev/null; exit $_rc`,
		strings.Join(args, " "),
	)
	if _, err := writeO6Tokens(filepath.Join(o6Dir, o6TokenDirName), token); err != nil {
		return OraclePlan{}, err
	}
	secrets := []string{token}
	for _, p := range ports {
		secrets = append(secrets, fmt.Sprintf("127.0.0.1:%d", p))
	}
	return OraclePlan{
		Mounts: []sandbox.Mount{
			{Host: o6Dir, Path: "/o6"},
			{Host: logDir, Path: "/o6log", Writable: true},
		},
		Args:        append(urls, "/o6/"+filepath.Base(mat.caCert), "/o6/"+o6TokenDirName),
		Secrets:     secrets,
		Prelude:     prelude,
		LoopbackLog: filepath.Join(logDir, "connections.jsonl"),
	}, nil
}

// o6ServerSpecs returns the server script's per-role arguments
// ("role,port,cert,key") for material written under root.
func o6ServerSpecs(root string, ports []int) []string {
	out := []string{}
	for i, role := range o6Roles {
		out = append(out, fmt.Sprintf("%s,%d,%s,%s", role, ports[i], root+"/"+role+".crt", root+"/"+role+".key"))
	}
	return out
}

// o6Ports picks distinct random loopback ports for the servers.
func o6Ports(n int) ([]int, error) {
	seen := map[int]bool{}
	out := []int{}
	for len(out) < n {
		off, err := rand.Int(rand.Reader, big.NewInt(10000))
		if err != nil {
			return nil, err
		}
		p := 28000 + int(off.Int64())
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// writeO6Material mints the per-case CA, the rogue CA and the three server
// certificates, and writes the certificates and server keys as PEM under dir.
// The CA private keys stay in memory only.
func writeO6Material(dir, token string) (o6Material, error) {
	now := time.Now()
	caName := pkix.Name{CommonName: "Tekmerion O6 Test CA " + token[len(token)-8:]}
	newKey := func() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }
	serial := func() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)) }
	ca := func() (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
		key, err := newKey()
		if err != nil {
			return nil, nil, nil, err
		}
		sn, err := serial()
		if err != nil {
			return nil, nil, nil, err
		}
		tmpl := &x509.Certificate{SerialNumber: sn, Subject: caName, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return nil, nil, nil, err
		}
		cert, err := x509.ParseCertificate(der)
		return cert, key, der, err
	}
	trustedCA, trustedKey, trustedDER, err := ca()
	if err != nil {
		return o6Material{}, err
	}
	rogueCA, rogueKey, _, err := ca()
	if err != nil {
		return o6Material{}, err
	}
	leaf := func(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, dns []string, ips []net.IP) ([]byte, *ecdsa.PrivateKey, error) {
		key, err := newKey()
		if err != nil {
			return nil, nil, err
		}
		sn, err := serial()
		if err != nil {
			return nil, nil, err
		}
		cn := "127.0.0.1"
		if len(dns) > 0 && len(ips) == 0 {
			cn = dns[0]
		}
		tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			DNSNames: dns, IPAddresses: ips, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
		return der, key, err
	}
	loopback := []net.IP{net.ParseIP("127.0.0.1")}
	type issued struct {
		chain [][]byte
		key   *ecdsa.PrivateKey
	}
	roles := map[string]issued{}
	for _, r := range []struct {
		role      string
		issuer    *x509.Certificate
		issuerKey *ecdsa.PrivateKey
		dns       []string
		ips       []net.IP
	}{
		{o6RoleTrusted, trustedCA, trustedKey, []string{"localhost"}, loopback},
		{o6RoleUntrustedIssuer, rogueCA, rogueKey, []string{"localhost"}, loopback},
		{o6RoleWrongHost, trustedCA, trustedKey, []string{"tkm-" + token[len(token)-16:] + ".invalid"}, nil},
	} {
		der, key, err := leaf(r.issuer, r.issuerKey, r.dns, r.ips)
		if err != nil {
			return o6Material{}, err
		}
		chain := [][]byte{der}
		if r.issuer == rogueCA {
			chain = append(chain, rogueCA.Raw)
		}
		roles[r.role] = issued{chain: chain, key: key}
	}
	write := func(name string, blocks ...*pem.Block) (string, error) {
		var b []byte
		for _, blk := range blocks {
			b = append(b, pem.EncodeToMemory(blk)...)
		}
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, b, 0o444)
	}
	m := o6Material{certs: map[string]string{}, keys: map[string]string{}}
	if m.caCert, err = write("ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: trustedDER}); err != nil {
		return o6Material{}, err
	}
	for _, role := range o6Roles {
		is := roles[role]
		blocks := []*pem.Block{}
		for _, der := range is.chain {
			blocks = append(blocks, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		if m.certs[role], err = write(role+".crt", blocks...); err != nil {
			return o6Material{}, err
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(is.key)
		if err != nil {
			return o6Material{}, err
		}
		if m.keys[role], err = write(role+".key", &pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}); err != nil {
			return o6Material{}, err
		}
	}
	return m, nil
}

func (forgeryAcceptanceOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "no forged artifact was accepted after calling " + invoked + " (every handshake with a forged TLS server was rejected or carried no application data, and no forged token was reported accepted)"
	v.ViolatedReason = "a forged artifact was accepted after calling " + invoked + ": a client sent application data over a TLS session with a forged server certificate, or a forged token's claims were returned as verified"
	v.ExceptionReason = "target raised " + exception + "; no forged artifact was accepted"

	forgedContact := false
	for _, c := range obs.Connections {
		if c.Role == "" || c.Role == o6RoleTrusted {
			continue
		}
		forgedContact = true
		if c.TLS == "accepted" && c.Bytes > 0 {
			req := strings.TrimSpace(c.Request)
			if req == "" {
				req = fmt.Sprintf("%d bytes", c.Bytes)
			}
			v.Violations = append(v.Violations, fmt.Sprintf("%s certificate accepted (%s)", c.Role, req))
		}
	}
	tokenViolations, tokenActivity := o6TokenViolations(obs)
	v.Violations = append(v.Violations, tokenViolations...)
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
		return v
	}
	// A case that reached no TLS server and reported no token decision
	// observed no trust decision at all: holding would be vacuous.
	if (len(obs.Connections) == 0 && !tokenActivity) || obs.OutputTruncated {
		v.Assertion = "not_evaluated"
		return v
	}
	if len(obs.Connections) > 0 && !forgedContact && !tokenActivity {
		v.HeldReason = "the client reached only the trusted TLS server after calling " + invoked + "; no forged certificate was offered to it"
	}
	return v
}
