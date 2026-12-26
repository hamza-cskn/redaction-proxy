package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/acplink"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// acpBridge is the sandbox's bridge with a scripted agent behind it: for
// each link with the password, the lines it was sent go to got, and the
// lines in say go back.
func acpBridge(t *testing.T, password string, got chan<- string, say <-chan string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != acplink.Path || r.Header.Get("Authorization") != "Bearer "+password {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		conn, _, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: redactproxy-acp\r\n\r\n")
		go func() {
			for line := range say {
				fmt.Fprintln(conn, line)
			}
		}()
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			got <- sc.Text()
		}
		got <- "the link ended"
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

// An editor on the host reaches the agent through the proxy as it is
// wired: with the password of its own and no other, what it types is
// redacted, what the agent says is shown in real form, and a proxy that
// stops ends the link on both sides.
func TestEditorTalksToTheAgent(t *testing.T) {
	secret := testkit.GitHub(91)
	got, say := make(chan string, 16), make(chan string, 16)
	var hostAddr, mk string
	r := startAppWith(t, func(cfg *Config, ls *Listeners) {
		cfg.ConsoleToken = "console-token"
		st, err := store.Open(cfg.StorePath, cfg.StoreKey, "c1")
		if err != nil {
			t.Fatal(err)
		}
		if mk, err = st.Register(secret, marker.Token, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
			t.Fatal(err)
		}
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		cfg.ACP = &ACPConfig{Bridge: acpBridge(t, "sandbox-pw", got, say), BridgePassword: "sandbox-pw", Password: "editor-pw", HostWorkspace: "/home/u/proj"}
		if ls.Host, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		hostAddr = ls.Host.Addr().String()
	})
	dial := func(password string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var conn net.Conn
		var err error
		for range 50 { // Run may not serve yet
			var refused *acplink.Refused
			if conn, err = acplink.Dial(ctx, hostAddr, password); err == nil || errors.As(err, &refused) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		return conn, err
	}
	for _, password := range []string{"console-token", "sandbox-pw", "tui-pw", ""} {
		var refused *acplink.Refused
		if _, err := dial(password); !errors.As(err, &refused) || refused.Status != http.StatusUnauthorized {
			t.Fatalf("password %q: %v", password, err)
		}
	}
	// The rest of the host listener is not the TUI's without a UI face.
	if resp, err := http.Get("http://" + hostAddr + "/api/session"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/session: %v %v", resp, err)
	}

	conn, err := dial("editor-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	next := func() string {
		t.Helper()
		select {
		case line := <-got:
			return line
		case <-time.After(20 * time.Second):
			t.Fatal("the agent got nothing")
			return ""
		}
	}
	fmt.Fprintf(conn, `{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"sessionId":"s","prompt":[{"type":"text","text":"is %s in /home/u/proj/.env?"}]}}`+"\n", secret)
	if line := next(); strings.Contains(line, secret) || !strings.Contains(line, "is "+mk+" in") {
		t.Fatalf("the agent got %s", line)
	}
	say <- `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"tool_call","toolCallId":"t","title":"cat ` + mk + `","locations":[{"path":"/workspace/.env"}]}}}`
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	var shown struct {
		Params struct {
			Update struct {
				Title     string
				Locations []struct{ Path string }
			}
		}
	}
	if json.Unmarshal([]byte(line), &shown); err != nil || shown.Params.Update.Title != "cat "+secret || shown.Params.Update.Locations[0].Path != "/home/u/proj/.env" {
		t.Fatalf("the editor got %s (%v)", line, err)
	}

	r.stop(t)
	if line := next(); line != "the link ended" {
		t.Fatalf("after the proxy stopped, the agent got %s", line)
	}
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("after the proxy stopped, the editor's link is open: %v", err)
	}
}
