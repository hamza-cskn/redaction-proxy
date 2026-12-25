package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/launch"
	"redactproxy/internal/testkit"
)

// aProxy is the console of a running sandbox's proxy.
type aProxy struct {
	fsproj.Unwritten
	hangs chan bool                 // it answers nothing that is typed, and says here that something was
	while func(n int) []alarm.Event // what happens when it is asked for the nth time what isn't written

	mu     sync.Mutex
	events []alarm.Event
	asked  int
}

func (p *aProxy) running(t *testing.T) *launch.Running {
	t.Helper()
	over := make(chan bool) // at the test's end: a client whose connection ends asks again, and nobody ends that one
	wait := func(req *http.Request) {
		select {
		case <-req.Context().Done():
		case <-over:
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer t" {
			t.Errorf("%s without the console's token", req.URL)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		switch strings.TrimPrefix(req.URL.Path, "/__redactproxy/") {
		case "unwritten":
			if p.asked++; p.while != nil {
				p.events = append(p.events, p.while(p.asked)...)
			}
			json.NewEncoder(w).Encode(p.Unwritten)
		case "status":
			fmt.Fprintf(w, `{"seq":%d}`, len(p.events))
		case "events":
			after, _ := strconv.Atoi(req.URL.Query().Get("after"))
			w.WriteHeader(http.StatusOK)
			for i, e := range p.events[after:] {
				e.Seq = uint64(after + i + 1)
				b, _ := json.Marshal(e)
				fmt.Fprintf(w, "data: %s\n\n", b)
			}
			w.(http.Flusher).Flush()
			p.mu.Unlock()
			wait(req)
			p.mu.Lock()
		default:
			if p.hangs != nil {
				p.mu.Unlock()
				select {
				case p.hangs <- true:
				default: // it asked before
				}
				wait(req)
				p.mu.Lock()
			}
			fmt.Fprint(w, "{}")
		}
	}))
	t.Cleanup(func() { close(over); srv.Close() })
	at, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(at.Port())
	return &launch.Running{HostPort: port, ConsoleToken: "t"}
}

const (
	lostQuestion = "\n1 file isn't written to your project yet: big2.txt (no space left on device). " +
		"Make room, and it is written without your doing; stop now, and it may never be. Stop anyway? [y/N] "
	goesOn = "It goes on. You are told here when it is written.\n"
)

var full = map[string]string{"big2.txt": "no space left on device"}

// A stop that would lose what the sandbox wrote is asked about, and only then,
// and only where somebody answers. (A trial: "Stopped. Your project stays as it
// is.", and the agent's file was nowhere.)
func TestStopThatWouldLose(t *testing.T) {
	for name, c := range map[string]struct {
		u      fsproj.Unwritten
		types  string
		nobody bool
		closed bool
		want   string
		asked  int
	}{
		"all is written":               {u: fsproj.Unwritten{Kept: true}, types: "stop\n", asked: 1},
		"the next start writes it":     {u: fsproj.Unwritten{Files: full, Kept: true}, types: "stop\n", asked: 1},
		"nothing is, and no list":      {u: fsproj.Unwritten{}, types: "stop\n", asked: 1},
		"no, no answer, then yes":      {u: fsproj.Unwritten{Files: full}, types: "stop\nn\nquit\n\nexit\nY\n", want: lostQuestion + goesOn + lostQuestion + goesOn + lostQuestion, asked: 3},
		"the terminal ends":            {u: fsproj.Unwritten{Files: full}, types: "stop\n", want: lostQuestion + "\n", asked: 1},
		"nobody sits there":            {u: fsproj.Unwritten{Files: full}, types: "stop\n", nobody: true, asked: 1},
		"the terminal is closed first": {u: fsproj.Unwritten{Files: full}, closed: true, asked: 1},
	} {
		t.Run(name, func(t *testing.T) {
			p := &aProxy{Unwritten: c.u}
			r := p.running(t)
			closed, hangUp := context.WithCancel(context.Background())
			defer hangUp()
			ctx, stop := context.WithCancel(closed)
			var typed io.Reader = strings.NewReader(c.types)
			if c.closed {
				typed = neverRead{}
				hangUp()
			}
			said := saying(t, nil, func() {
				left, gone := attend(ctx, stop, closed, r, typedIn(typed), !c.nobody)
				if gone != nil || left.Any() != (len(c.u.Files) > 0 || !c.u.Kept) || left.Lost() != (len(c.u.Files) > 0 && !c.u.Kept) {
					t.Errorf("left %+v, gone: %v", left, gone)
				}
			})
			if said != c.want || p.asked != c.asked {
				t.Errorf("said %q, want %q; the proxy was asked %d times", said, c.want, p.asked)
			}
		})
	}
}

type neverRead struct{}

func (neverRead) Read([]byte) (int, error) { select {} }

// saying returns what do prints. hear is told all of it each time there is more.
func saying(t *testing.T, hear func(string), do func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	said := make(chan string)
	go func() {
		var all strings.Builder
		b := make([]byte, 4096)
		for {
			n, err := r.Read(b)
			if all.Write(b[:n]); err != nil {
				said <- all.String()
				return
			} else if hear != nil {
				hear(all.String())
			}
		}
	}()
	do()
	w.Close()
	return <-said
}

// The console goes on where it was when the user stays: what happened during the
// question is told, a connection that was blocked then too, and nothing twice.
func TestConsoleGoesOnAfterTheQuestion(t *testing.T) {
	blocked := func(dest string) alarm.Event {
		return alarm.Event{Severity: alarm.Notice, Face: "gateway", Kind: "blocked", Dest: dest, Count: 1}
	}
	p := &aProxy{Unwritten: fsproj.Unwritten{Files: full}, events: []alarm.Event{blocked("self-test")}}
	p.while = func(n int) []alarm.Event {
		if n > 1 {
			return nil
		}
		return []alarm.Event{blocked("in-between"), {Severity: alarm.Notice, Face: "files", Kind: "a file waits", Path: "a.txt", Count: 1}}
	}
	r := p.running(t)
	typed, user := io.Pipe()
	answers := []struct{ after, types string }{{"", "stop\n"}, {lostQuestion, "n\n"}, {"a.txt", "stop\n"}, {lostQuestion, "y\n"}}
	go io.WriteString(user, answers[0].types)
	at, next := 0, 1
	ctx, stop := context.WithCancel(context.Background())
	said := saying(t, func(all string) {
		if next < len(answers) && strings.Contains(all[at:], answers[next].after) {
			at = len(all)
			go io.WriteString(user, answers[next].types)
			next++
		}
	}, func() { attend(ctx, stop, context.Background(), r, typedIn(typed), true) })
	if strings.Contains(said, "self-test") || strings.Count(said, "in-between") != 1 || strings.Count(said, "a.txt") != 1 || strings.Count(said, lostQuestion) != 2 {
		t.Errorf("the console: %s", said)
	}
}

// A proxy that doesn't answer what was typed holds up no stop.
func TestStopWhileTheProxyHangs(t *testing.T) {
	defer func(d time.Duration) { patience = d }(patience)
	patience = 50 * time.Millisecond
	p := &aProxy{Unwritten: fsproj.Unwritten{Files: full}, hangs: make(chan bool, 1)}
	r := p.running(t)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan launch.Unwritten)
	go func() {
		left, _ := attend(ctx, stop, context.Background(), r, typedIn(strings.NewReader("list\n")), true)
		done <- left
	}()
	<-p.hangs
	stop()
	select {
	case left := <-done:
		if left.Any() {
			t.Errorf("it knows what isn't written: %+v", left)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the stop waits for the proxy")
	}
}

// A line that is typed while nobody waits for one any more is the next one's.
func TestTypedLineIsNotLost(t *testing.T) {
	r, w := io.Pipe()
	typed := typedIn(r)
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if s, ok := typed.next(ctx); ok {
		t.Fatalf("typed %q", s)
	}
	go io.WriteString(w, "y\n")
	var out bytes.Buffer
	if typed.stay(context.Background(), &out, "Stop anyway?") {
		t.Error("the yes went to the call before")
	}
}

// Whatever ends the sandbox, the user is told what isn't in the project yet: by
// the console, by "stop" in another window, and before "reset" removes it.
func TestStoppedWithSomethingUnwritten(t *testing.T) {
	ws, _, _ := project(t)
	state, err := launch.StateDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(state, "left", "list.json")
	path := os.Getenv("PATH")
	t.Setenv("PATH", path+":/usr/bin:/bin")
	for name, c := range map[string]struct{ list, says, next, goes string }{
		"a full disk": {`{"big2.txt":{"why":"no space left on device"}}`, "1 file isn't written to your project yet: big2.txt (no space left on device). ",
			"Make room and start again: it is written then.\n", "It goes too.\n"},
		"nobody knows": {`?"big2.txt":{"why":"no space left on device"}}`, "What the sandbox wrote last may be missing in your project. ",
			"The next start looks for it.\n", "It goes too.\n"},
		"nothing": {`{}`, "", "", ""},
	} {
		// The proxy's last pass writes the list when Compose stops it.
		docker := strings.Replace(workingDocker, `*" ps -q proxy")`, `*" down -t 10") mkdir -p `+filepath.Dir(list)+`; echo '`+c.list+`' > `+list+` ;;
*" ps -aq") echo 0123456789ab ;;
*" ps -q proxy")`, 1)
		if err := os.WriteFile(filepath.Join(path, "docker"), []byte("#!/bin/sh\n"+docker+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		types(t, "stop\n")
		console, stopped := "\nStopped. "+c.says+c.next, "at the next start.\n"+c.says+c.next
		if c.says == "" {
			console = "\nStopped. Your project stays as it is.\n"
		}
		if code, said := atTerminal(t, true, "linux"); code != 0 || !strings.HasSuffix(said, console) {
			t.Errorf("%s: the console: exit %d\n%s", name, code, said)
		}
		if code, said := atTerminal(t, true, "linux", "stop"); code != 0 || !strings.HasSuffix(said, stopped) {
			t.Errorf("%s: stop: exit %d\n%s", name, code, said)
		}
		types(t, "n\n")
		code, said := atTerminal(t, true, "linux", "reset")
		if code == 0 || c.says != "" && !strings.Contains(said, "\n"+c.says+c.goes) || c.says == "" && strings.Contains(said, "your project yet") {
			t.Errorf("%s: reset: exit %d\n%s", name, code, said)
		}
	}
}

// The proxy alone ends, by a crash or because the machine has no memory left. The console
// asks three times before it believes that, and Docker may take ten seconds more to stop the
// sandbox, which writes all that time.
func TestSandboxThatOutlivedTheProxy(t *testing.T) {
	ws, _, _ := project(t)
	state, err := launch.StateDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(state, "left")
	path := os.Getenv("PATH")
	t.Setenv("PATH", path+":/usr/bin:/bin")
	// Up, a pass writes that nothing is left. From the second time it is asked for on
	// there is no proxy.
	docker := strings.Replace(workingDocker, `*" ps -q proxy") echo`, `*" ps -q sandbox") echo 0123456789ab ;;
*" ps -q proxy") mkdir -p `+left+`; [ -e `+left+`/list.json ] && exit; echo {} > `+left+`/list.json; echo`, 1)
	if err := os.WriteFile(filepath.Join(path, "docker"), []byte("#!/bin/sh\n"+docker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	types(t, "")
	code, said := atTerminal(t, true, "linux", "launch", "-no-window")
	const last = "\nStopped. What the sandbox wrote last may be missing in your project. The next start looks for it.\n"
	if code != 1 || !strings.Contains(said, "Ready.") || !strings.Contains(said, last) {
		t.Errorf("exit %d\n%s", code, said)
	}
}

// "stop" in another window looks for the list of what isn't written where the state
// usually is. A sandbox with a directory of its own for that (launch -state-dir) has the
// list there, and the user isn't told of a file that is missing in the project.
func TestStopWithAStateDirectoryOfItsOwn(t *testing.T) {
	ws, _, _ := project(t)
	usual, err := launch.StateDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("PATH")
	t.Setenv("PATH", path+":/usr/bin:/bin")
	for _, c := range []struct {
		name, state string
		gap         testkit.Gap
	}{
		{"its own", t.TempDir(), testkit.Wrong},
		{"the usual one", usual, testkit.Works},
	} {
		list := filepath.Join(c.state, "left", "list.json")
		docker := `case "$*" in
*" ps -aq") echo 0123456789ab ;;
*" down -t 10") mkdir -p ` + filepath.Dir(list) + `; echo '{"big2.txt":{"why":"no space left on device"}}' > ` + list + ` ;;
esac`
		if err := os.WriteFile(filepath.Join(path, "docker"), []byte("#!/bin/sh\n"+docker+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		// It says so by itself, or it takes the option that launch and reset have.
		told, says := false, ""
		for _, args := range [][]string{{"stop"}, {"stop", "-state-dir", c.state}} {
			_, said := atTerminal(t, true, "linux", args...)
			told, says = told || strings.Contains(said, "isn't written to your project yet: big2.txt"), says+said
		}
		if _, err := os.Stat(list); err != nil {
			t.Fatal(err)
		}
		testkit.Check(t, c.gap, told, "%s: %q", c.name, says)
	}
}
