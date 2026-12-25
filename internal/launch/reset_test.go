package launch

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// hasMoved writes a store with two values, of which one was put where no rule
// finds it if moved is set.
func hasMoved(t *testing.T, file string, key []byte, moved bool) {
	t.Helper()
	st, err := store.Open(file, key, "rp-abc123")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"where a rule finds it", "in a command"} {
		mk, err := st.Register(v, marker.Password, store.Origin{Source: store.SourceFile, Ref: "compose.yml"})
		if err != nil {
			t.Fatal(err)
		}
		if moved && v == "in a command" {
			st.SetMoved(marker.FindAll(mk)[0].ID)
		}
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
}

// A project that was started by way of a link has its state under that name. The
// store that stays is found from the folder itself as well, as the old one was.
func TestResetKeepsTheName(t *testing.T) {
	_, home := folders(t)
	link := home + "/link/proj"
	if err := os.Symlink(home+"/work", home+"/link"); err != nil {
		t.Fatal(err)
	}
	p := project()
	p.Workspace = link
	b, err := p.Compose()
	if err != nil {
		t.Fatal(err)
	}
	state, err := StateDir(link)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(state, composeFile), string(b))
	keys := &memKeys{}
	key, err := storeKey(func(string) string { return "" }, keys)
	if err != nil {
		t.Fatal(err)
	}
	hasMoved(t, filepath.Join(state, storeFile), key, true)
	run := func(context.Context, io.Reader, []string, string, ...string) ([]byte, error) { return nil, nil }
	for _, ws := range []string{link, home + "/work/proj"} {
		if n, err := Reset(context.Background(), ws, "", false, Deps{Run: run, Getenv: func(string) string { return "" }, Keys: keys}); n != 1 || err != nil {
			t.Errorf("%s: %d values stay, %v", ws, n, err)
		}
	}
}

// What the agent put where no rule finds it is in clear for the next one, if
// the store goes that knows it. So a reset leaves a store with that, where it can
// open the old one, and says beforehand where it can't. It makes no key.
func TestResetKeepsWhatWasMoved(t *testing.T) {
	none := func(string) string { return "" }
	kept := &memKeys{}
	key, err := storeKey(none, kept)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		moved  bool
		spoil  bool // the store's file
		keys   *memKeys
		forget bool
		fails  bool // docker doesn't remove the image
		stays  int
		shut   bool
	}{
		{name: "a value was moved", moved: true, keys: kept, stays: 1},
		{name: "forgotten", moved: true, keys: kept, forget: true},
		{name: "none was", keys: kept},
		{name: "the key is gone", moved: true, keys: &memKeys{}, shut: true},
		{name: "the key is another", moved: true, keys: &memKeys{items: map[string]string{StoreKeyAccount: strings.Repeat("ab", 32)}}, shut: true},
		{name: "the store is spoilt", moved: true, spoil: true, keys: kept, shut: true},
		{name: "the image stays", moved: true, keys: kept, fails: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			for _, f := range []string{"container-id", "launch.json", "trash/shop/a.txt", "store.next"} {
				write(t, filepath.Join(state, f), "rp-abc123\n")
			}
			file := filepath.Join(state, storeFile)
			hasMoved(t, file, key, c.moved)
			if c.spoil {
				write(t, file, readFile(file)+"x")
			}
			before, sets := readFile(file), c.keys.sets
			run := func(_ context.Context, _ io.Reader, _ []string, _ string, args ...string) ([]byte, error) {
				if args[0] == "image" && c.fails {
					return []byte("conflict: image is being used"), errors.New("exit status 1")
				}
				return nil, nil
			}
			d, ws := Deps{Run: run, Log: io.Discard, Getenv: none, Keys: c.keys}, t.TempDir()
			k, err := WhatIsKept(ws, state, d)
			if err != nil || (k.Shut != nil) != c.shut || readFile(file) != before {
				t.Fatalf("%+v, %v", k, err)
			}
			n, err := Reset(context.Background(), ws, state, c.forget, d)
			if n != c.stays || (err != nil) != c.fails || c.keys.sets != sets {
				t.Fatalf("%d values stay, %v, %d keys were made", n, err, c.keys.sets-sets)
			}
			left, _ := os.ReadDir(state)
			switch {
			case c.fails:
				if len(left) != 5 || readFile(file) != before {
					t.Errorf("what is left when Docker fails: %v", left)
				}
			case c.stays == 0:
				if exists(state) {
					t.Errorf("left: %v", left)
				}
			default:
				if len(left) != 1 || !exists(file) {
					t.Fatalf("left: %v", left)
				}
				st, err := store.Open(file, key, "rp-def456")
				if err != nil {
					t.Fatal(err)
				}
				if es := st.Entries(); len(es) != c.stays || es[0].Value != "in a command" {
					t.Errorf("the new store has %v", es)
				}
				if k, err := WhatIsKept(ws, state, d); err != nil || !k.There || k.Shut != nil {
					t.Errorf("the next reset: %+v, %v", k, err)
				}
				if n, err := Reset(context.Background(), ws, state, true, d); n != 0 || err != nil || exists(state) {
					t.Errorf("forgotten later: %d, %v", n, err)
				}
			}
		})
	}
}

// The address of a server that a sandbox wrote isn't the user's after a reset either: the
// next launch would let a password go there that stands beside it.
func TestResetKeepsWhatASandboxNamed(t *testing.T) {
	none, keys := func(string) string { return "" }, &memKeys{}
	key, err := storeKey(none, keys)
	if err != nil {
		t.Fatal(err)
	}
	run := func(context.Context, io.Reader, []string, string, ...string) ([]byte, error) { return nil, nil }
	for _, forget := range []bool{false, true} {
		state := filepath.Join(t.TempDir(), "state")
		file := filepath.Join(state, storeFile)
		write(t, filepath.Join(state, "container-id"), "rp-abc123\n")
		hasMoved(t, file, key, false)
		st, err := store.Open(file, key, "rp-abc123")
		if err != nil {
			t.Fatal(err)
		}
		st.Settle()
		st.SandboxNamed([]string{"db.other.internal"})
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		if n, err := Reset(context.Background(), t.TempDir(), state, forget, Deps{Run: run, Log: io.Discard, Getenv: none, Keys: keys}); n != 0 || err != nil {
			t.Fatalf("%d values stay, %v", n, err)
		}
		if exists(state) == forget {
			t.Fatalf("forget %v: the state is there: %v", forget, exists(state))
		}
		if forget {
			continue
		}
		if st, err = store.Open(file, key, "rp-def456"); err != nil {
			t.Fatal(err)
		}
		if es := st.Entries(); len(es) != 0 || st.UsersHost("db.other.internal") || !st.UsersHost("db.dev.internal") {
			t.Errorf("the new store has %v; the sandbox's address is the user's: %v", es, st.UsersHost("db.other.internal"))
		}
	}
}

// Reset removes the sandbox image the launcher built, named after the
// state's container ID, before the state goes; an image already gone is
// no error.
func TestResetRemovesSandboxImage(t *testing.T) {
	for _, c := range []struct {
		name, id, out string
		fail          bool
		wantRm        string
		wantErr       bool
	}{
		{name: "removed", id: "rp-abc123\n", wantRm: "redactproxy-sandbox:rp-abc123"},
		{name: "already gone", id: "rp-abc123\n", out: "Error response from daemon: No such image: redactproxy-sandbox:rp-abc123", fail: true,
			wantRm: "redactproxy-sandbox:rp-abc123"},
		{name: "in use", id: "rp-abc123\n", out: "Error response from daemon: conflict: image is being used", fail: true,
			wantRm: "redactproxy-sandbox:rp-abc123", wantErr: true},
		{name: "no container id"},
		{name: "malformed container id", id: "-bad id\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			os.MkdirAll(state, 0o700)
			os.WriteFile(filepath.Join(state, "launch.json"), []byte("{}"), 0o600)
			if c.id != "" {
				os.WriteFile(filepath.Join(state, "container-id"), []byte(c.id), 0o600)
			}
			var cmds [][]string
			run := func(_ context.Context, _ io.Reader, _ []string, name string, args ...string) ([]byte, error) {
				cmds = append(cmds, append([]string{name}, args...))
				if len(args) > 0 && args[0] == "image" && c.fail {
					return []byte(c.out), errors.New("exit status 1")
				}
				return nil, nil
			}
			_, err := Reset(context.Background(), t.TempDir(), state, false, Deps{Run: run, Log: io.Discard})
			if (err != nil) != c.wantErr {
				t.Fatalf("err %v", err)
			}
			var rm []string
			for _, cmd := range cmds {
				if len(cmd) > 2 && cmd[1] == "image" {
					rm = cmd
				}
			}
			if c.wantRm == "" && rm != nil || c.wantRm != "" && strings.Join(rm, " ") != "docker image rm "+c.wantRm {
				t.Fatalf("commands %q", cmds)
			}
			// The TUIs are asked for first, then all else goes before the image.
			if len(cmds) < 2 || strings.Join(cmds[0][:2], " ") != "docker ps" || strings.Join(cmds[1][:2], " ") != "docker compose" {
				t.Fatalf("compose down didn't run first: %q", cmds)
			}
			if _, err := os.Stat(state); os.IsNotExist(err) == c.wantErr {
				t.Fatalf("state dir removed %v, want %v", os.IsNotExist(err), !c.wantErr)
			}
		})
	}
}
