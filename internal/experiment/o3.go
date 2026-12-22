package experiment

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// LoopbackConnection is one connection observed by the O3 loopback listener
// inside the worker's isolated network namespace.
type LoopbackConnection struct {
	Remote  string `json:"remote"`
	Request string `json:"request"`
	Bytes   int    `json:"bytes"`
	// Role and TLS are set by the O6 forgery-acceptance servers only: the
	// server (certificate) the client reached, and "accepted" or
	// "rejected: <error>" for its TLS handshake.
	Role string `json:"role,omitempty"`
	TLS  string `json:"tls,omitempty"`
}

// o3ListenerScript runs strictly on 127.0.0.1 inside the worker's private
// bubblewrap network namespace (which has no external routes), logs every
// connection as JSONL, and exits on SIGTERM.
const o3ListenerScript = `import json, os, signal, socket, sys, threading

port = int(sys.argv[1])
log_path = sys.argv[2]
ready_path = sys.argv[3]
stop = threading.Event()

def on_term(*_):
    stop.set()

signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
srv.settimeout(0.1)

with open(ready_path, "w") as rf:
    rf.write("ready\n")

while not stop.is_set():
    try:
        conn, addr = srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    try:
        conn.settimeout(1.0)
        data = b""
        try:
            data = conn.recv(512)
        except OSError:
            pass
        first = data.split(b"\n", 1)[0].decode("utf-8", "replace").strip()[:256]
        rec = {"remote": "%s:%d" % (addr[0], addr[1]), "request": first, "bytes": len(data)}
        with open(log_path, "a", encoding="utf-8") as lf:
            lf.write(json.dumps(rec) + "\n")
            lf.flush()
        try:
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        except OSError:
            pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
srv.close()
`

// loopbackListenerOracle (O3) detects outbound network requests (such as SSRF)
// using a listener bound exclusively to 127.0.0.1 inside the worker's isolated
// network namespace. Prepare mints a per-case token and loopback port, mounts
// the read-only listener script and a dedicated log directory, and appends the
// listener URL as the trailing harness argument. Evaluate inspects the log
// collected by trusted host code after worker exit.
type loopbackListenerOracle struct{}

func (loopbackListenerOracle) Name() string { return "loopback-listener" }

func (loopbackListenerOracle) Prepare(_ Case, dir string) (OraclePlan, error) {
	tokBytes := make([]byte, 12)
	if _, err := rand.Read(tokBytes); err != nil {
		return OraclePlan{}, err
	}
	token := "tekmerion-ssrf-" + hex.EncodeToString(tokBytes)
	portOffset, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return OraclePlan{}, err
	}
	port := int(18000 + portOffset.Int64())

	o3Dir := filepath.Join(dir, "o3")
	logDir := filepath.Join(dir, "o3log")
	if err := os.MkdirAll(o3Dir, 0o700); err != nil {
		return OraclePlan{}, err
	}
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return OraclePlan{}, err
	}
	scriptHost := filepath.Join(o3Dir, "listener.py")
	if err := os.WriteFile(scriptHost, []byte(o3ListenerScript), 0o444); err != nil {
		return OraclePlan{}, err
	}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/%s", port, token)
	prelude := fmt.Sprintf(
		`python3 /o3/listener.py %d /o3log/connections.jsonl /o3log/ready >/dev/null 2>&1 & _o3pid=$!; _i=0; while [ ! -f /o3log/ready ] && [ $_i -lt 50 ]; do sleep 0.05; _i=$((_i+1)); done; "$@"; _rc=$?; kill $_o3pid 2>/dev/null; wait $_o3pid 2>/dev/null; exit $_rc`,
		port,
	)
	return OraclePlan{
		Mounts: []sandbox.Mount{
			{Host: scriptHost, Path: "/o3/listener.py"},
			{Host: logDir, Path: "/o3log", Writable: true},
		},
		Args:        []string{endpoint},
		Secrets:     []string{token, fmt.Sprintf("127.0.0.1:%d", port)},
		Prelude:     prelude,
		LoopbackLog: filepath.Join(logDir, "connections.jsonl"),
		Endpoint:    endpoint,
	}, nil
}

func (loopbackListenerOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "the loopback listener observed no outbound connection after calling " + invoked
	v.ViolatedReason = "the loopback listener observed an outbound connection derived from case input after calling " + invoked
	v.ExceptionReason = "target raised " + exception + "; the loopback listener observed no outbound connection"

	token := ""
	if len(obs.Secrets) > 0 {
		token = obs.Secrets[0]
	}
	for _, conn := range obs.Connections {
		label := "loopback connection"
		if token != "" && strings.Contains(conn.Request, token) {
			label = "loopback connection carrying case token"
		}
		req := strings.TrimSpace(conn.Request)
		if req != "" {
			v.Violations = append(v.Violations, fmt.Sprintf("%s (%s)", label, req))
		} else {
			v.Violations = append(v.Violations, fmt.Sprintf("%s from %s (%d bytes)", label, conn.Remote, conn.Bytes))
		}
	}
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
		return v
	}
	if obs.OutputTruncated {
		v.Assertion = "not_evaluated"
	}
	return v
}

// ReadLoopbackLog reads JSONL connection records written by the O3 listener.
func ReadLoopbackLog(path string) ([]LoopbackConnection, error) { return readLoopbackLog(path) }

// readLoopbackLog reads JSONL connection records written by the O3 listener.
// An absent file means zero connections were received.
func readLoopbackLog(path string) ([]LoopbackConnection, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []LoopbackConnection
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec LoopbackConnection
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("loopback log: %w", err)
		}
		out = append(out, rec)
		if len(out) >= 64 {
			break
		}
	}
	return out, sc.Err()
}

// StartHostLoopbackListener starts an in-process 127.0.0.1 listener that writes
// the same JSONL format as the sandboxed O3 listener. It is used by offline
// oracle/control tests where bubblewrap is unavailable.
func StartHostLoopbackListener(ctx context.Context, logPath string) (addr string, closeFn func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 512)
			n, _ := conn.Read(buf)
			first, _, _ := strings.Cut(string(buf[:n]), "\n")
			first = strings.TrimSpace(first)
			if len(first) > 256 {
				first = first[:256]
			}
			rec := LoopbackConnection{Remote: conn.RemoteAddr().String(), Request: first, Bytes: n}
			b, _ := json.Marshal(rec)
			mu.Lock()
			if f, ferr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); ferr == nil {
				_, _ = f.Write(append(b, '\n'))
				_ = f.Close()
			}
			mu.Unlock()
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			_ = conn.Close()
		}
	}()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}, nil
}
