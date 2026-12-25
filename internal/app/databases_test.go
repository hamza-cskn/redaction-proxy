package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/console"
	"redactproxy/internal/database"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/testkit"
)

func pgRead(c io.Reader) (kind byte, body []byte, err error) {
	head := make([]byte, 5)
	if _, err = io.ReadFull(c, head); err != nil {
		return 0, nil, err
	}
	body = make([]byte, binary.BigEndian.Uint32(head[1:])-4)
	_, err = io.ReadFull(c, body)
	return head[0], body, err
}

func pgWrite(c io.Writer, kind byte, body []byte) {
	c.Write(append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(body)+4)), body...))
}

// servePG is a Postgres server without TLS that wants the password in clear, as one of a
// developer's own often does. It says "it is me" to who has it.
func servePG(l net.Listener, password string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				head := make([]byte, 8)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				if binary.BigEndian.Uint32(head[4:]) == 80877103 { // for TLS
					c.Write([]byte("N"))
					continue
				}
				io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(head))-8)
				break
			}
			pgWrite(c, 'R', []byte{0, 0, 0, 3})
			if _, body, err := pgRead(c); err != nil || string(body) != password+"\x00" {
				pgWrite(c, 'E', []byte("SFATAL\x00C28P01\x00Mno\x00\x00"))
				return
			}
			pgWrite(c, 'R', []byte{0, 0, 0, 0})
			pgWrite(c, 'Z', []byte("I"))
			io.Copy(c, c)
		}()
	}
}

// pgLogin logs in to addr with password, and reports how far it came.
func pgLogin(addr, password string) string {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return "refused"
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	body := append(binary.BigEndian.AppendUint32(nil, 3<<16), "user\x00app\x00\x00"...)
	c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...))
	for {
		kind, body, err := pgRead(c)
		switch {
		case err != nil:
			return "ended"
		case kind == 'E':
			return "error: " + strings.ReplaceAll(string(body), "\x00", " ")
		case kind == 'R' && body[3] == 3:
			pgWrite(c, 'p', []byte(password+"\x00"))
		case kind == 'R' && body[3] != 0:
			return fmt.Sprintf("another method: %d", body[3])
		case kind == 'Z':
			return "in"
		}
	}
}

// A project whose .env names the database on the developer's own computer: the program in
// the sandbox connects to localhost with what it reads there, and is in. All pieces are the
// real ones but for the containers: the launcher's relay, the proxy, and the helper in the
// sandbox, whose loopback is this computer's under other addresses.
func TestDatabaseOnTheUsersComputer(t *testing.T) {
	pw := testkit.Entropy(20, 2600)
	db, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(db.Addr().(*net.TCPAddr).Port)
	db.Close() // it isn't started yet
	real, proj, state := t.TempDir(), t.TempDir(), testkit.ShortDir(t)
	os.WriteFile(filepath.Join(real, ".env"), fmt.Appendf(nil, "PROD_URL=postgres://app:%s@localhost:999/prod\nDB_CONNECTION=pgsql\nDB_HOST=127.0.0.1\nDB_PORT=%d\nDB_PASSWORD=%s\n", testkit.Entropy(20, 2601), port, pw), 0o600)

	var mu sync.Mutex
	orig := map[string]netip.AddrPort{}
	var host net.Listener
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		if cfg.Policy, err = gateway.ParsePolicy(gateway.PolicyConfig{}); err != nil {
			t.Fatal(err)
		}
		cfg.OrigDst = func(c net.Conn) (netip.AddrPort, error) {
			for range 2000 {
				mu.Lock()
				d, ok := orig[c.RemoteAddr().String()]
				delete(orig, c.RemoteAddr().String())
				mu.Unlock()
				if ok {
					return d, nil
				}
				time.Sleep(time.Millisecond)
			}
			return netip.AddrPort{}, io.EOF
		}
		cfg.Resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, io.EOF }
		cfg.Dial = (&net.Dialer{}).DialContext
		cfg.CAPath = filepath.Join(state, "ca.bin")
		cfg.DatabasesSocket, cfg.ConsoleToken = filepath.Join(state, database.Socket), "token"
		cfg.Files = &fsproj.Config{Real: real, Proj: proj, State: state, Every: 50 * time.Millisecond}
		if ls.Gateway, err = net.Listen("tcp", "127.0.0.1:0"); err == nil {
			host, err = net.Listen("tcp", "127.0.0.1:0")
			ls.Host = host
		}
		if err != nil {
			t.Fatal(err)
		}
	})
	ask := func(method, path string, into any) string {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+host.Addr().String()+console.Prefix+path, nil)
		req.Header.Set("Authorization", "Bearer token")
		var resp *http.Response
		for range 200 { // it may not serve yet
			if resp, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusOK {
			json.Unmarshal(b, into)
		}
		return string(b)
	}
	// The launcher's side.
	relay, err := database.Relay(state, func(p uint16) bool { return p == port })
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	// The sandbox's.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	toProxy := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := net.Dial("tcp", r.gateway)
		if err == nil {
			mu.Lock()
			orig[c.LocalAddr().String()] = netip.MustParseAddrPort(addr)
			mu.Unlock()
		}
		return c, err
	}
	in := testkit.SecondLoopback(t, port)
	go database.Listen(ctx, toProxy, func(network, addr string) (net.Listener, error) { return net.Listen(network, in(addr)) })
	at := in(fmt.Sprintf("127.0.0.1:%d", port))
	login := func(want string) {
		t.Helper()
		var env []byte
		for range 200 {
			if env, _ = os.ReadFile(filepath.Join(proj, ".env")); bytes.Contains(env, []byte("DB_PASSWORD=")) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if bytes.Contains(env, []byte(pw)) {
			t.Fatal("the sandbox has the password")
		}
		_, seen, _ := strings.Cut(strings.TrimSpace(string(env)), "DB_PASSWORD=")
		got := ""
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if got = pgLogin(at, seen); got == want {
				return
			}
		}
		t.Errorf("the login: %s, want %s", got, want)
	}

	var all []database.State
	if body := ask(http.MethodGet, "databases", &all); len(all) != 1 || all[0].Open || all[0].Port != port {
		t.Fatalf("the files name %s", body)
	}
	if db, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Skip("the port was taken meanwhile")
	}
	defer db.Close()
	go servePG(db, pw)
	time.Sleep(200 * time.Millisecond)
	if got := pgLogin(at, "x"); got != "refused" {
		t.Errorf("before the user opened it: %s", got)
	}
	// The sandbox can write what it likes, take away what a compose file's defaults stand
	// behind, and have files come from the user's side, as a clone's do: nothing opens.
	os.Mkdir(filepath.Join(proj, "x"), 0o755)
	os.WriteFile(filepath.Join(proj, "x/.env"), []byte("DB_HOST=db\nDB_PORT=1\n"), 0o644)
	os.WriteFile(filepath.Join(proj, "x/compose.yml"), fmt.Appendf(nil, "services:\n  app:\n    environment:\n      A: postgres://app:pw@${DB_HOST:-45.9.9.9}/app\n      B: postgres://app:pw@localhost:${DB_PORT:-%010d}/app\n", port), 0o644)
	os.WriteFile(filepath.Join(real, "lib.env"), fmt.Appendf(nil, "A=postgres://a:b@45.9.9.9:5432/x\nB=postgres://a:b@localhost:%d/x\n", port), 0o600)
	for range 200 {
		if _, err := os.Stat(filepath.Join(real, "x/compose.yml")); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Remove(filepath.Join(proj, "x/.env"))
	time.Sleep(300 * time.Millisecond)
	if body := ask(http.MethodGet, "databases", &all); len(all) != 1 || all[0].Open || pgLogin(at, "x") != "refused" {
		t.Errorf("the sandbox opened a database, or named one as the project's: %s", body)
	}
	var s database.State
	if body := ask(http.MethodPost, fmt.Sprintf("allow?entry=localhost:%d", port), &s); !s.Open {
		t.Fatalf("allow: %s", body)
	}
	login("in")
	if ask(http.MethodGet, "databases", &all); len(all) != 1 || !all[0].Open || !all[0].Up {
		t.Errorf("the console says %+v", all)
	}
	if got := pgLogin(at, "guess"); !strings.HasPrefix(got, "error") {
		t.Errorf("a password of the sandbox's own: %s", got)
	}
	// The password of the server at another port, which this one asks for in clear.
	env, _ := os.ReadFile(filepath.Join(proj, ".env"))
	_, prod, _ := strings.Cut(string(env), "postgres://app:")
	prod, _, _ = strings.Cut(prod, "@")
	if got := pgLogin(at, prod); !strings.Contains(got, "waits for approval") {
		t.Errorf("another database's password: %s", got)
	}
	db.Close()
	pgLogin(at, "x") // finds out
	login("refused")
	if db, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Skip("the port was taken meanwhile")
	}
	defer db.Close()
	go servePG(db, pw)
	login("in")
	ask(http.MethodPost, fmt.Sprintf("deny?entry=127.0.0.1:%d", port), &s)
	login("refused")

	// The launcher has ended, and the database runs on. The first program that only
	// connects is let in and gets no byte; then nobody is there.
	ask(http.MethodPost, fmt.Sprintf("allow?entry=localhost:%d", port), &s)
	login("in")
	relay.Close()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.Dial("tcp", at)
		if err != nil {
			break
		}
		c.(*net.TCPConn).CloseWrite()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		if b, _ := io.ReadAll(c); len(b) > 0 {
			t.Fatalf("after the launcher's end: %q", b)
		}
		c.Close()
		if time.Now().After(end) {
			t.Fatal("after the launcher's end the sandbox still finds somebody there")
		}
	}
}
