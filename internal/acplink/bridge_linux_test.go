package acplink

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The bridge serves each link in a process of its own: here, this test
// binary again.
func TestMain(m *testing.M) {
	if i := len(os.Args) - len(strings.Fields(os.Getenv("ACPLINK_TEST_AGENT"))); os.Getenv("ACPLINK_TEST_AGENT") != "" && i > 0 {
		if err := ServeOne(os.Args[i:]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// bridge starts a bridge whose agent is a shell script, and returns its
// address.
func bridge(t *testing.T, script string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	agent := []string{"/bin/sh", "-c", script}
	t.Setenv(PasswordEnv, bridgePassword)
	t.Setenv("ACPLINK_TEST_AGENT", "/bin/sh -c script")
	go Bridge(addr, bridgePassword, []string{os.Args[0]}, agent)
	for range 500 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the bridge does not listen")
	return ""
}

func dial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := Dial(ctx, addr, bridgePassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	return conn, bufio.NewReader(conn)
}

func line(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	s, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("the link gave %q: %v", s, err)
	}
	return strings.TrimSpace(s)
}

func pid(t *testing.T, r *bufio.Reader) int {
	t.Helper()
	n, err := strconv.Atoi(line(t, r))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// dead waits until none of the processes runs any more.
func dead(t *testing.T, what string, pids ...int) {
	t.Helper()
	deadline := time.Now().Add(grace + 20*time.Second)
	for _, p := range pids {
		for {
			stat, err := os.ReadFile("/proc/" + strconv.Itoa(p) + "/stat")
			if err != nil || strings.HasPrefix(string(stat[bytes.LastIndexByte(stat, ')')+1:]), " Z") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: process %d still runs: %s", what, p, stat)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func TestBridge(t *testing.T) {
	addr := bridge(t, `echo "password=[$`+PasswordEnv+`]"; head -c 3000000 /dev/zero >&2; while read l; do echo "agent: $l"; done`)
	conn, r := dial(t, addr)
	// The agent runs without the bridge's password, and more on its
	// standard error than the log takes does not hold it up.
	if got := line(t, r); got != "password=[]" {
		t.Fatalf("the agent's environment: %s", got)
	}
	conn.Write([]byte("hello\n"))
	if got := line(t, r); got != "agent: hello" {
		t.Fatalf("the link gave %q", got)
	}
	// A second link has an agent of its own.
	conn2, r2 := dial(t, addr)
	line(t, r2)
	conn2.Write([]byte("two\n"))
	conn.Write([]byte("one\n"))
	if a, b := line(t, r), line(t, r2); a != "agent: one" || b != "agent: two" {
		t.Fatalf("the links gave %q and %q", a, b)
	}

	for _, password := range []string{"", "wrong", hostPassword} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, err := Dial(ctx, addr, password)
		cancel()
		if !refused(err, http.StatusUnauthorized) {
			t.Errorf("password %q: %v", password, err)
		}
	}
}

// What the agent started ends with it, whichever way: a child, a child in
// a session of its own (out of the agent's process group), and a child of
// that one whose parent has gone.
const family = `
echo $$
setsid sh -c 'sleep 301 & echo $!; echo $$; exec sleep 302' &
sleep 303 &
echo $!
`

func TestBridgeKillsWhatTheAgentStarted(t *testing.T) {
	for name, c := range map[string]struct {
		script string
		end    func(conn net.Conn, agent int)
	}{
		// The agent ends by itself when its input does; its children don't.
		"the link ends": {family + "cat >/dev/null", func(conn net.Conn, _ int) { conn.Close() }},
		// An agent that doesn't end is not waited for longer than grace.
		"the link ends and the agent goes on": {family + "while :; do sleep 1; done", func(conn net.Conn, _ int) { conn.Close() }},
		// The trial: the adapter alone was killed, and Claude Code lived on.
		"the agent is killed": {family + "cat >/dev/null", func(_ net.Conn, agent int) { syscall.Kill(agent, syscall.SIGKILL) }},
		"the agent ends":      {family + "read l", func(conn net.Conn, _ int) { conn.Write([]byte("bye\n")) }},
	} {
		t.Run(name, func(t *testing.T) {
			conn, r := dial(t, bridge(t, c.script))
			pids := []int{pid(t, r), pid(t, r), pid(t, r), pid(t, r)}
			c.end(conn, pids[0]) // the agent's own comes first
			dead(t, name, pids...)
			// And the link ends: the proxy then tells the editor.
			if _, err := r.ReadByte(); err == nil {
				t.Error("the link is still open")
			}
		})
	}
}
