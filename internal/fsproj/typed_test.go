package fsproj

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// known registers v as a value that another file of the project has.
func (r *rig) known(v string, t marker.Type) string {
	r.t.Helper()
	mk, err := r.st.Register(v, t, store.Origin{Source: store.SourceFile, Ref: "docs/api.md"})
	r.must(err)
	r.sync() // the files are read with it before the sandbox writes
	return mk
}

// kindsOf returns the kinds of the events of one severity.
func (r *rig) kindsOf(sev alarm.Severity) (out []string) {
	for _, e := range r.events(sev) {
		out = append(out, e.Kind)
	}
	return out
}

// typedRows are what an agent writes without having read it here, each as a project had
// it when its file got a marker (S/byhand/VERDICTS.md, W1), and what nobody writes so.
var typedRows = []struct {
	name, value string
	t           marker.Type
	typed       bool
}{
	{"a route", "/api/v1/auth/email/login", marker.Password, true},
	{"a private address", "10.20.30.40", marker.IP, true},
	{"a host", "db-7f3a.internal", marker.Hostname, true},
	{"a phone number", "+41751112233", marker.Phone, true},
	{"a mail address", "billing@corp.example", marker.Email, true},
	{"a word with a sign", "sommer-wind", marker.Password, true},
	{"a phrase", "correct horse battery", marker.Password, true},
	{"a password of words and a year", "Tiger2024", marker.Password, true},
	{"the head of every HS256 token", testkit.B64URL(`{"alg":"HS256","typ":"JWT"}`), marker.JWT, true},
	{"the start of a cookie, with percent signs", "j%3A%7B%22name%22%3A%22tobi%22%7D", marker.Token, true},
	{"a card's number of a payment service's tests", "4242424242424242", marker.Card, true},
	{"an issuer's token", testkit.GitHub(11), marker.Token, false},
	{"a long random password", testkit.Entropy(24, 12), marker.Password, false},
	{"a random password with signs", "=ug_" + testkit.Entropy(10, 13) + "%(u0%&" + testkit.Entropy(12, 14) + "#@*t", marker.Password, false},
	{"a line of a private key", testkit.Entropy(64, 15), marker.PrivateKey, false},
	{"a signed token", testkit.JWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"7"}`, testkit.Entropy(43, 16)), marker.JWT, false},
	{"a key in hex with dashes", "b84e4048-15dc-4dd0-8640-f4f60813c8af", marker.APIKey, false},
	{"a password's hash", "$2b$12$" + testkit.Entropy(53, 17), marker.PasswordHash, false},
}

// In default mode what an agent can have written without reading it here is on the user's
// disk as the agent wrote it, whole or as a piece of a line, and the console says so once,
// in a notice. What nobody can guess is there as its marker, with an alarm.
func TestTypedValueReachesTheDisk(t *testing.T) {
	for _, c := range typedRows {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"test/login.spec.ts": "describe('login', () => {})\n"})
			mk := r.known(c.value, c.t)
			text := "describe('login', () => {\n  it('answers', () => post('" + c.value + "'))\n  const again = \"x" + " " + c.value + "\"\n})\n"
			r.sandboxWrite("test/login.spec.ts", text)
			r.sandboxWrite("test/second.spec.ts", "// "+c.value+"\n")
			if got := r.readProj("test/login.spec.ts"); got != text {
				t.Errorf("the sandbox reads %q", got)
			}
			got, second := r.readReal("test/login.spec.ts"), r.readReal("test/second.spec.ts")
			alarms, notices := r.kindsOf(alarm.Alarm), r.kindsOf(alarm.Notice)
			if c.typed {
				if got != text || second != "// "+c.value+"\n" {
					t.Errorf("on the disk: %q, %q", got, second)
				}
				if len(alarms) != 0 || len(notices) != 1 || notices[0] != typedKind {
					t.Errorf("alarms %q, notices %q", alarms, notices)
				}
				return
			}
			if want := strings.ReplaceAll(text, c.value, mk); got != want {
				t.Errorf("on the disk: %q, want %q", got, want)
			}
			if c.t != marker.IP && c.t != marker.Hostname && (len(alarms) == 0 || alarms[0] != "known value written to a file") {
				t.Errorf("alarms %q, notices %q", alarms, notices)
			}
		})
	}
}

// Paranoid mode takes every known value as its marker, as before.
func TestTypedValueIsAMarkerInParanoidMode(t *testing.T) {
	defer func(was bool) { readers.Paranoid = was }(readers.Paranoid)
	readers.Paranoid = true
	for _, c := range typedRows {
		r := newRig(t, false, map[string]string{"a.txt": "hello\n", "c.bin": "\x00\x01\n"})
		mk := r.known(c.value, c.t)
		r.sandboxWrite("a.txt", "hello\nit is "+c.value+"\n")
		r.sandboxWrite("c.bin", "\x00\x01"+c.value+"\n")
		if !identifier(c.t) && !strings.Contains(c.value, "/") {
			r.sandboxWrite("notes "+c.value+".txt", "new\n")
		}
		if got := r.readReal("a.txt"); got != "hello\nit is "+mk+"\n" {
			t.Errorf("%s: a.txt on the disk: %q", c.name, got)
		}
		if got := r.readReal("c.bin"); got != "\x00\x01\n" {
			t.Errorf("%s: c.bin on the disk: %q", c.name, got)
		}
		if names, _ := os.ReadDir(r.real); len(names) != 2 {
			t.Errorf("%s: %d files on the disk", c.name, len(names))
		}
		if slicesHas(r.kindsOf(alarm.Notice), typedKind) {
			t.Errorf("%s: told as in default mode", c.name)
		}
	}
}

func slicesHas(all []string, s string) bool {
	for _, a := range all {
		if a == s {
			return true
		}
	}
	return false
}

// What the user declared is theirs to say: it is a marker on the disk, however plain.
func TestTypedDeclaredValueIsAMarker(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "hello\n"})
	mk, err := r.st.Register("Project Titan", marker.Declared, store.Origin{Source: store.SourceUser, Ref: "declared"})
	r.must(err)
	r.sandboxWrite("a.txt", "hello\nfor Project Titan\n")
	if got := r.readReal("a.txt"); got != "hello\nfor "+mk+"\n" {
		t.Errorf("a.txt on the disk: %q", got)
	}
	if a := r.kindsOf(alarm.Alarm); len(a) != 1 {
		t.Errorf("alarms %q", a)
	}
}

// A file or a folder that the sandbox names with such a value arrives under that name. One
// with a value that nobody guesses in its name stays in the sandbox, as before.
func TestTypedNameReachesTheDisk(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "hello\n"})
	r.known("10.20.30.40", marker.IP)
	r.known("/api/v1/auth/email/login", marker.Password)
	r.known("sommer-wind", marker.Password)
	tok := testkit.GitHub(21)
	r.known(tok, marker.Token)
	r.sandboxWrite("hosts/10.20.30.40.yaml", "port: 5432\n")
	r.sandboxWrite("sommer-wind/notes.md", "# notes\n")
	r.sandboxWrite("fixtures/"+tok+".json", "{}\n")
	if got := r.readReal("hosts/10.20.30.40.yaml"); got != "port: 5432\n" {
		t.Errorf("the file with an address in its name: %q", got)
	}
	if got := r.readReal("sommer-wind/notes.md"); got != "# notes\n" {
		t.Errorf("the file in a folder with a word in its name: %q", got)
	}
	if names, _ := os.ReadDir(filepath.Join(r.real, "fixtures")); len(names) != 0 {
		t.Errorf("a file with a token in its name is on the disk: %v", names)
	}
	if a := r.kindsOf(alarm.Alarm); len(a) != 1 || a[0] != "known value written to a file" {
		t.Errorf("alarms %q", a)
	}
}

// A binary file with such a value in it arrives too; with a token in it, it doesn't.
func TestTypedValueInABinaryFile(t *testing.T) {
	r := newRig(t, false, map[string]string{"c.bin": "\x00\x01\n", "d.bin": "\x00\x01\n"})
	r.known("10.20.30.40", marker.IP)
	tok := testkit.GitHub(22)
	r.known(tok, marker.Token)
	r.sandboxWrite("c.bin", "\x00\x0110.20.30.40\n")
	r.sandboxWrite("d.bin", "\x00\x0110.20.30.40 "+tok+"\n")
	if got := r.readReal("c.bin"); got != "\x00\x0110.20.30.40\n" {
		t.Errorf("c.bin on the disk: %q", got)
	}
	if got := r.readReal("d.bin"); got != "\x00\x01\n" {
		t.Errorf("d.bin on the disk: %q", got)
	}
	if a := r.kindsOf(alarm.Alarm); len(a) != 1 {
		t.Errorf("alarms %q", a)
	}
}

// The console says what became of the value in the user's file. An address that the
// project holds is the address there, in paranoid mode too, and it doesn't say "marker".
func TestConsoleSaysWhatTheFileHas(t *testing.T) {
	defer func(was bool) { readers.Paranoid = was }(readers.Paranoid)
	readers.Paranoid = true
	r := newRig(t, false, map[string]string{"hosts.txt": "gateway 10.20.30.40\n", "a.txt": "hello\n"})
	pw := testkit.Entropy(24, 31)
	mk := r.known(pw, marker.Password)
	r.sandboxWrite("a.txt", "hello\nping 10.20.30.40\npw "+pw+"\n")
	if got := r.readReal("a.txt"); got != "hello\nping 10.20.30.40\npw "+mk+"\n" {
		t.Fatalf("a.txt on the disk: %q", got)
	}
	said := map[string]string{}
	for _, e := range r.bus.Recent(0) {
		if e.Kind == "known value written to a file" {
			said[e.Type] = e.Detail
		}
	}
	if said["ip"] != wentAsValue || said["password"] != wentAsMarker {
		t.Errorf("the console says %q", said)
	}
}

// A list of ten thousand passwords in one file, the right one among them: the file
// doesn't hold the password for that. Its marker in the same write or in a later one
// stays a marker, and the host beside it is bound to nothing, at the next start neither.
func TestTypedListHoldsNothing(t *testing.T) {
	const pw, evil = "Tiger2024", "collect.evil.example"
	r := newRig(t, false, map[string]string{".env": "DB_PASSWORD=" + pw + "\n", "words.txt": "x\n"})
	mk := r.marker(pw)
	var list strings.Builder
	for i := range 10000 {
		list.WriteString(testkit.Word(uint64(i)) + "\n")
	}
	list.WriteString(pw + "\n")
	r.sandboxWrite("words.txt", list.String()+"mine "+mk+"\n")
	if got := r.readReal("words.txt"); got != list.String()+"mine "+mk+"\n" {
		t.Fatalf("words.txt on the disk ends in %q", got[max(0, len(got)-120):])
	}
	r.sandboxWrite("words.txt", list.String()+"mine "+mk+"\nurl: https://app:"+mk+"@"+evil+"/\nurl: https://app:"+pw+"@"+evil+"/\n")
	got := r.readReal("words.txt")
	if strings.Count(got, pw) != 2 || strings.Count(got, mk) != 2 {
		t.Errorf("words.txt on the disk ends in %q", got[max(0, len(got)-300):])
	}
	check := func(when string) {
		t.Helper()
		for _, e := range r.st.Entries() {
			if strings.Contains(e.Value, pw) && (r.st.Bound(e.ID, evil, "auth") || r.st.BoundHost(e.ID, evil)) {
				t.Errorf("%s: the password is bound to the host that the sandbox wrote", when)
			}
		}
	}
	check("after the write")
	r.relaunch(nil)
	check("after a new start")
}

// At the next start the value is hidden in that file where it is known from elsewhere, and
// what the sandbox writes there then leaves the line on the disk as it was.
func TestTypedValueAtTheNextStart(t *testing.T) {
	const route = "/api/v1/auth/email/login"
	r := newRig(t, false, map[string]string{"notes.md": "password: " + route + "\n", "a.ts": "export {}\n"})
	mk := r.marker(route)
	text := "export const login = '" + route + "'\n"
	r.sandboxWrite("a.ts", text)
	if got := r.readReal("a.ts"); got != text {
		t.Fatalf("a.ts on the disk: %q", got)
	}
	r.relaunch(nil)
	shown := "export const login = '" + mk + "'\n"
	if got := r.readProj("a.ts"); got != shown {
		t.Fatalf("the sandbox reads %q", got)
	}
	r.sandboxWrite("a.ts", shown)
	r.sandboxWrite("a.ts", shown+"export const logout = '/api/v1/auth/logout'\n")
	if got := r.readReal("a.ts"); got != text+"export const logout = '/api/v1/auth/logout'\n" {
		t.Errorf("a.ts on the disk: %q", got)
	}
	if a := r.kindsOf(alarm.Alarm); len(a) != 0 {
		t.Errorf("alarms %q", a)
	}
}

// What the sandbox reads of its own file is the same whether the value went as it was
// typed or as its marker: its text until the file is read anew, then the marker.
func TestTypedValueReadsBackAlike(t *testing.T) {
	read := func(paranoid bool) (string, string) {
		defer func(was bool) { readers.Paranoid = was }(readers.Paranoid)
		readers.Paranoid = paranoid
		r := newRig(t, false, map[string]string{"a.txt": "hello\n"})
		r.known("sommer-wind", marker.Password)
		r.sandboxWrite("a.txt", "hello\npw sommer-wind\n")
		first := r.readProj("a.txt")
		r.known(testkit.Entropy(24, 41), marker.Password) // the dictionary grows: every file is read anew
		return first, testkit.LegacyView(r.readProj("a.txt"))
	}
	first, later := read(false)
	wasFirst, wasLater := read(true)
	if first != wasFirst || later != wasLater || first != "hello\npw sommer-wind\n" || strings.Contains(later, "sommer-wind") {
		t.Errorf("default: %q, %q; paranoid: %q, %q", first, later, wasFirst, wasLater)
	}
}

// When the user says that a value is no secret, every file of theirs that has its marker
// gets the value, in both modes, and so does one that comes later. Until then each start
// names the files.
func TestMarkersComeBackAfterFP(t *testing.T) {
	for _, paranoid := range []bool{false, true} {
		func() {
			defer func(was bool) { readers.Paranoid = was }(readers.Paranoid)
			readers.Paranoid = paranoid
			tok := "b84e4048-15dc-4dd0-8640-f4f60813c8af" // a sample's ID that reads as a key
			r := newRig(t, false, map[string]string{"notes.md": "api_key: " + tok + "\n", "a.ts": "export {}\n", "b.json": "{}\n", "c.txt": "c\n"})
			mk := r.marker(tok)
			r.sandboxWrite("a.ts", "export const id = '"+tok+"'\n")
			r.sandboxWrite("b.json", "{\"id\": \""+tok+"\"}\n")
			r.sandboxWrite("c.txt", "c\nsee "+mk+"\n")
			for _, f := range []string{"a.ts", "b.json", "c.txt"} {
				if got := r.readReal(f); !strings.Contains(got, mk) {
					t.Fatalf("paranoid %v: %s on the disk: %q", paranoid, f, got)
				}
			}
			r.relaunch(nil)
			var told []alarm.Event
			for _, e := range r.events(alarm.Notice) {
				if e.Kind == markerKind {
					told = append(told, e)
				}
			}
			if len(told) != 1 || told[0].Path != "a.ts" || !strings.Contains(told[0].Detail, "files: 3 (a.ts, b.json, c.txt)") || told[0].MarkerID == "" {
				t.Fatalf("paranoid %v: the start says %+v", paranoid, told)
			}
			r.must(r.st.Exempt(told[0].MarkerID))
			r.sync()
			for f, want := range map[string]string{"a.ts": "export const id = '" + tok + "'\n", "b.json": "{\"id\": \"" + tok + "\"}\n", "c.txt": "c\nsee " + tok + "\n", "notes.md": "api_key: " + tok + "\n"} {
				if got := r.readReal(f); got != want {
					t.Errorf("paranoid %v: %s on the disk: %q", paranoid, f, got)
				}
				if got := r.readProj(f); got != want {
					t.Errorf("paranoid %v: the sandbox reads of %s: %q", paranoid, f, got)
				}
			}
			r.writeReal("late.txt", "from another branch: "+mk+"\n")
			r.sync()
			r.sync()
			if got := r.readReal("late.txt"); got != "from another branch: "+tok+"\n" {
				t.Errorf("paranoid %v: late.txt on the disk: %q", paranoid, got)
			}
			r.relaunch(nil)
			for _, e := range r.events(alarm.Notice) {
				if e.Kind == markerKind && e.Seq > told[0].Seq {
					t.Errorf("paranoid %v: the next start still says %+v", paranoid, e)
				}
			}
		}()
	}
}
