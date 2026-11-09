package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// running is the whole proxy started on ephemeral ports, as the binary
// would start it, with a fake Anthropic upstream.
type running struct {
	llm, dnsUDP string
	cancel      func()
	done        chan error
	mu          sync.Mutex
	upstream    [][]byte
	cfg         Config
}

func (r *running) bodies() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(bytes.Join(r.upstream, []byte("\n")))
}

// startApp runs the proxy for container c1. seed, if set, prepares the
// store file first.
func startApp(t *testing.T, declared []string, seed func(path string, key []byte)) *running {
	t.Helper()
	r := &running{done: make(chan error, 1)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.upstream = append(r.upstream, b)
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"type":"message","role":"assistant","content":[{"type":"text","text":"ok"}]}`)
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	r.cfg = Config{
		Upstream: u, APIKey: "real-key", Client: up.Client(),
		StorePath: filepath.Join(t.TempDir(), "store.bin"), StoreKey: bytes.Repeat([]byte{3}, 32), ContainerID: "c1",
		Declared: declared, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if seed != nil {
		seed(r.cfg.StorePath, r.cfg.StoreKey)
	}
	llm, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsU, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsT, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.llm, r.dnsUDP = "http://"+llm.Addr().String(), dnsU.LocalAddr().String()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.done <- Run(ctx, r.cfg, Listeners{LLM: llm, DNSUDP: dnsU, DNSTCP: dnsT}) }()
	t.Cleanup(func() { r.stop(t) })
	return r
}

func (r *running) stop(t *testing.T) {
	if r.cancel == nil {
		return
	}
	r.cancel()
	r.cancel = nil
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func (r *running) ask(t *testing.T, text string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"model": "m", "max_tokens": 8,
		"messages": []any{map[string]any{"role": "user", "content": text}}})
	resp, err := http.Post(r.llm+"/v1/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func (r *running) resolve(t *testing.T, name string) ([]netip.Addr, error) {
	t.Helper()
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", r.dnsUDP)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return res.LookupNetIP(ctx, "ip4", name+".")
}

func TestRunEndToEnd(t *testing.T) {
	declared := "project-" + "nightingale"
	// Another container's marker, in the same store file.
	var foreign string
	r := startApp(t, []string{declared}, func(path string, key []byte) {
		st, err := store.Open(path, key, "c0")
		if err != nil {
			t.Fatal(err)
		}
		foreign, _ = st.Register("10.99.99.99", marker.IP, store.Origin{Source: store.SourceSandbox})
		st.Flush()
	})
	token := testkit.GitHub(5)
	r.ask(t, "token "+token+", codename "+declared+", database at 10.20.30.40")

	sent := r.bodies()
	testkit.AssertNoLeak(t, sent, "upstream", token, declared, "10.20.30.40")
	var ipMarker string
	for _, m := range marker.FindAll(sent) {
		if m.Type == marker.IP {
			ipMarker = marker.Format(m.Type, m.ID)
		}
	}
	if ipMarker == "" || !strings.Contains(sent, "__redacted_declared_") {
		t.Fatalf("markers missing upstream: %s", sent)
	}

	// The model may use the IP marker as a connection target (§3.4).
	addrs, err := r.resolve(t, ipMarker)
	if err != nil || len(addrs) != 1 || !netip.MustParsePrefix("198.18.0.0/15").Contains(addrs[0]) {
		t.Fatalf("marker resolved to %v, %v", addrs, err)
	}
	if _, err := r.resolve(t, marker.Format(marker.IP, strings.Repeat("0", 32))); err == nil {
		t.Fatal("an unregistered marker resolved")
	}
	// Markers are resolved only in the container they were issued in (§4.1).
	if _, err := r.resolve(t, foreign); err == nil {
		t.Fatal("another container's marker resolved")
	}
	// A registered ID under another type is not that value's marker.
	if _, err := r.resolve(t, marker.Format(marker.Hostname, marker.FindAll(ipMarker)[0].ID)); err == nil {
		t.Fatal("an IP's ID resolved as a hostname marker")
	}

	// The values are on disk after shutdown.
	r.stop(t)
	st, err := store.Open(r.cfg.StorePath, r.cfg.StoreKey, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.InScope(marker.FindAll(ipMarker)[0].ID); !ok {
		t.Fatal("store not flushed on shutdown")
	}
}

func TestParseDeclared(t *testing.T) {
	values, short, err := ParseDeclared([]byte(`["alpha-codename", "ab", "alpha-codename"]`))
	if err != nil || len(values) != 2 || len(short) != 1 || short[0] != 1 {
		t.Fatalf("got %q %v %v", values, short, err)
	}
	for _, bad := range []string{`{"a":1}`, `["x"]`, `not json`, `[1, 2]`} {
		if _, _, err := ParseDeclared([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		} else if strings.Contains(err.Error(), "alpha") {
			t.Errorf("error echoes an entry: %v", err)
		}
	}
}
