package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The question about the project's database comes before OpenCode's window, which covers
// what stands here. Enter alone is a no, and a script isn't asked.
func TestLaunchAsksForTheDatabase(t *testing.T) {
	for _, c := range []struct {
		typed string
		tty   bool
		says  string
		opens bool
	}{
		{"y\nstop\n", true, "the sandbox can now use the database at localhost:5432", true},
		{"\nstop\n", true, "localhost:5432 stays closed. If the app needs it after all, type: allow localhost:5432", false},
		{"what?\nstop\n", true, "localhost:5432 stays closed.", false},
		{"stop\n", false, "To let the sandbox use it, type: allow localhost:5432", false},
	} {
		_, log, _ := project(t)
		up := filepath.Join(filepath.Dir(log), "up")
		os.WriteFile(filepath.Join(os.Getenv("PATH"), "docker"), []byte("#!/bin/sh\ncase \"$*\" in *\" up \"*) echo > "+up+".asked; until [ -e "+up+" ]; do :; done ;; esac\n"+workingDocker+"\n"), 0o755)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close() // the launch wants it free, until the proxy has it
		var opened atomic.Bool
		go func() {
			for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				if _, err := os.Stat(up + ".asked"); err == nil {
					break
				}
			}
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			os.WriteFile(up, nil, 0o644)
			if err != nil {
				t.Error(err)
				return
			}
			t.Cleanup(func() { l.Close() })
			http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				const db = `{"host":"localhost","port":5432,"kind":"PostgreSQL","file":".env","open":`
				switch {
				case strings.HasSuffix(r.URL.Path, "/databases"):
					fmt.Fprint(w, "["+db+"false}]")
				case strings.HasSuffix(r.URL.Path, "/allow"):
					opened.Store(r.URL.Query().Get("entry") == "localhost:5432")
					fmt.Fprint(w, db+"true}")
				default:
					http.NotFound(w, r)
				}
			}))
		}()
		types(t, c.typed)
		code, said := atTerminal(t, c.tty, "linux", "launch", "-port", fmt.Sprint(port))
		question, says, ready := strings.Index(said, "Let the agent use it? [y/N] "), strings.Index(said, c.says), strings.Index(said, "\nReady. ")
		if code != 0 || (question >= 0) != c.tty || says < question || ready < says || says < 0 {
			t.Errorf("%q, a terminal: %v: exit %d\n%s", c.typed, c.tty, code, said)
		}
		if c.tty && !strings.Contains(said, "\nThis project's files name a database on your computer:\n  localhost:5432 (PostgreSQL), in .env\n") {
			t.Errorf("the question is\n%s", said)
		}
		if opened.Load() != c.opens {
			t.Errorf("%q: opened: %v", c.typed, opened.Load())
		}
	}
}
