package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/marker"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestRegisterPersistReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	v0 := s.Version()
	mk, err := s.Register("S3cretPassw0rd!", marker.Password, Origin{Source: SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Version() != v0+1 {
		t.Fatal("version did not change on a new entry")
	}
	again, _ := s.Register("S3cretPassw0rd!", marker.Token, Origin{Source: SourceSandbox, InSandbox: true})
	if again != mk {
		t.Fatalf("second registration changed the marker: %s vs %s", again, mk)
	}
	if s.Version() != v0+1 {
		t.Fatal("version changed on an existing entry")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("S3cretPassw0rd!")) {
		t.Fatal("store file contains the plaintext value")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode %v, want 0600", info.Mode().Perm())
	}

	s2, err := Open(path, key(1), "c2")
	if err != nil {
		t.Fatal(err)
	}
	m := marker.FindAll(mk)[0]
	e, ok := s2.Lookup(m.ID)
	if !ok || e.Value != "S3cretPassw0rd!" || e.Type != marker.Password {
		t.Fatalf("reloaded entry wrong: %+v", e)
	}
	if !e.InSandbox {
		t.Fatal("InSandbox should have been set by the second observation")
	}
	if !s2.Registered(m.ID) || s2.Registered("00000000000000000000000000000000") {
		t.Fatal("Registered() wrong")
	}
	// Seen again from another container: both containers are recorded.
	if _, err := s2.Register("S3cretPassw0rd!", marker.Password, Origin{Source: SourceSandbox}); err != nil {
		t.Fatal(err)
	}
	e, _ = s2.Lookup(m.ID)
	if len(e.Containers) != 2 {
		t.Fatalf("containers = %v, want [c1 c2]", e.Containers)
	}
}

func TestWrongKeyFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, _ := Open(path, key(1), "c1")
	s.Register("value-123456", marker.APIKey, Origin{Source: SourceFile})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, key(2), "c1"); err == nil {
		t.Fatal("opening with the wrong key should fail")
	}
}

func TestRejectsBadInput(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "s"), key(1), "c1")
	if _, err := s.Register("", marker.Password, Origin{}); err == nil {
		t.Fatal("empty value accepted")
	}
	if _, err := s.Register("x", marker.Type("bad_type"), Origin{}); err == nil {
		t.Fatal("invalid type accepted")
	}
	if _, err := Open("x", key(1), ""); err == nil {
		t.Fatal("empty container ID accepted")
	}
}

func TestRelayedPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	a, b := [32]byte{1}, [32]byte{2}
	s.AddRelayed(a)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if !s2.Relayed(a) || s2.Relayed(b) {
		t.Fatal("relayed hashes not persisted")
	}
}

// A marker is de-redacted only inside the containers it was issued in (§4.1).
func TestInScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s1, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := s1.Register("10.20.30.40", marker.IP, Origin{Source: SourceSandbox})
	id := marker.FindAll(mk)[0].ID
	if e, ok := s1.InScope(id); !ok || e.Value != "10.20.30.40" {
		t.Fatalf("issued in c1, not in scope there: %+v %v", e, ok)
	}
	if _, ok := s1.InScope("00000000000000000000000000000000"); ok {
		t.Fatal("unregistered ID in scope")
	}
	s1.Flush()
	s2, err := Open(path, key(1), "c2")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.InScope(id); ok {
		t.Fatal("marker issued in c1 is in scope in c2")
	}
	// Seen in c2 too: now it is in scope there.
	s2.Register("10.20.30.40", marker.IP, Origin{Source: SourceSandbox})
	if _, ok := s2.InScope(id); !ok {
		t.Fatal("marker seen in c2 is not in scope there")
	}
}

// Blocked de-redactions are queued for approval between sessions (§8).
// Approvals persist; nothing is approved automatically.
func TestApprovalQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, _ := Open(path, key(1), "c1")
	mk, _ := s.Register("S3cretPassw0rd!", marker.Password, Origin{Source: SourceFile, Ref: ".env", Rule: "assignment"})
	id := marker.FindAll(mk)[0].ID
	req := Approval{ID: id, Host: "db-admin.internal", Position: "auth", Reason: "not bound"}
	s.Queue(req)
	s.Queue(req) // the same request again is one entry, seen twice
	s.Queue(Approval{ID: id, Host: "db-admin.internal", Position: "body", Reason: "not bound"})
	if p := s.Pending(); len(p) != 2 || p[0].Count != 2 || p[0].Type != marker.Password || p[0].Rule != "assignment" || p[0].Source != SourceFile {
		t.Fatalf("pending: %+v", p)
	}
	if s.Approved(id, "db-admin.internal", "auth") {
		t.Fatal("queued means approved")
	}
	s.Flush()
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("db-admin.internal")) {
		t.Fatal("the queue is stored in the clear")
	}

	// Between sessions: approve one, deny the other.
	s2, _ := Open(path, key(1), "c1")
	if err := s2.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	if err := s2.Decide(0, false); err != nil { // the body request, now first
		t.Fatal(err)
	}
	if err := s2.Decide(0, true); err == nil {
		t.Fatal("deciding a request that isn't there")
	}
	s2.Flush()
	s3, _ := Open(path, key(1), "c1")
	if !s3.Approved(id, "db-admin.internal", "auth") || s3.Approved(id, "db-admin.internal", "body") || s3.Approved(id, "other.internal", "auth") {
		t.Fatal("approvals wrong after reload")
	}
	if len(s3.Pending()) != 0 {
		t.Fatalf("decided requests still pending: %+v", s3.Pending())
	}
	// A denied request that comes back is queued again.
	s3.Queue(Approval{ID: id, Host: "db-admin.internal", Position: "body", Reason: "not bound"})
	if len(s3.Pending()) != 1 {
		t.Fatal("a request denied once is never asked about again")
	}
}

// A value registered as unmatched (a plain word hidden in place) keeps that
// flag across a reload; a later registration that wants it matched wins,
// and the version changes so matchers rebuild.
func TestUnmatchedFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	mk, err := s.Register("postgres", marker.Token, Origin{Source: SourceFile, Unmatched: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	e, ok := s2.InScope(marker.FindAll(mk)[0].ID)
	if !ok || e.Value != "postgres" || !e.Unmatched {
		t.Fatalf("after reload: %+v %v", e, ok)
	}
	v := s2.Version()
	if _, err := s2.Register("postgres", marker.Password, Origin{Source: SourceFile}); err != nil {
		t.Fatal(err)
	}
	if e, _ := s2.Lookup(e.ID); e.Unmatched || s2.Version() == v {
		t.Fatalf("a matched registration didn't win: %+v", e)
	}
	v = s2.Version()
	s2.Register("postgres", marker.Token, Origin{Source: SourceFile, Unmatched: true})
	if e, _ := s2.Lookup(e.ID); e.Unmatched || s2.Version() != v {
		t.Fatalf("an unmatched registration took a matched value back: %+v", e)
	}
}

// A value's origin is that of its first registration: seen again in
// another host's response, it doesn't become that host's value (an
// approval scoped to a host's own values must not cover a value the
// sandbox passed through it).
func TestOriginKeptAcrossRegistrations(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store.bin"), key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := s.Register("tok-value-1234567", marker.Token, Origin{Source: SourceFile, Ref: ".env"})
	s.Register("tok-value-1234567", marker.Token, Origin{Source: SourceResponse, Ref: "k8s.example"})
	if e, _ := s.Lookup(marker.FindAll(mk)[0].ID); e.Source != SourceFile || e.Ref != ".env" {
		t.Errorf("origin changed: %+v", e)
	}
}

// Declaring a value the store already holds (from a Secret, as a token)
// makes it declared: matched however short, from the declared file, not
// the host's, and still Unmatched no more; the marker keeps its type so
// markers already issued stay valid. It holds across a reload.
func TestDeclaredWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, _ := Open(path, key(1), "c1")
	mk, _ := s.Register("7Q4z", marker.Token, Origin{Source: SourceResponse, Ref: "k8s.example", Unmatched: true})
	v := s.Version()
	mk2, _ := s.Register("7Q4z", marker.Declared, Origin{Source: SourceFile, Ref: "declared"})
	if mk2 != mk || s.Version() == v {
		t.Fatalf("marker %q→%q, version %d→%d", mk, mk2, v, s.Version())
	}
	s.Flush()
	s2, _ := Open(path, key(1), "c1")
	e, _ := s2.Lookup(marker.FindAll(mk)[0].ID)
	if !e.Declared || e.Unmatched || e.Source != SourceFile || e.Ref != "declared" || e.Type != marker.Token {
		t.Errorf("after declaring: %+v", e)
	}
	// A later registration from a response doesn't undo it.
	s2.Register("7Q4z", marker.Token, Origin{Source: SourceResponse, Ref: "k8s.example", Unmatched: true})
	if e, _ := s2.Lookup(e.ID); !e.Declared || e.Unmatched || e.Ref != "declared" {
		t.Errorf("undone: %+v", e)
	}
}

// Loopback and unspecified addresses, localhost and Docker's default bridge
// gateway are no secrets by their nature: every machine has them.
func TestNonSecret(t *testing.T) {
	for _, v := range []string{"127.0.0.1", "127.0.0.53", "127.0.0.1/8", "::1", "::1/128", "::1%lo0", "::ffff:127.0.0.1",
		"0.0.0.0", "0.0.0.0/0", "::", "localhost", "LOCALHOST", "172.17.0.1",
		// Addresses everyone knows.
		"255.255.255.255", "224.0.0.251", "224.0.0.0/4", "ff02::1", "169.254.169.254",
		"192.0.2.1", "192.0.2.0/24", "198.51.100.2", "203.0.113.7", "2001:db8::1", "2001:db8::/32",
		"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
		"2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe",
		"::ffff:8.8.8.8",
		// GitHub's and example.com's, which tests take for a public address (epicweb-dev/epic-stack).
		"140.82.112.4", "140.82.127.255", "140.82.112.0/20", "143.55.64.1", "185.199.108.153", "192.30.252.0/22",
		"2606:50c0:8000::153", "2a0a:a440::1", "93.184.216.34", "93.184.215.14", "2606:2800:220:1:248:1893:25c8:1946",
		// Networks larger than anybody's: the halves of a VPN's default route
		// (netbox), the rest of the Internet as WireGuard's AllowedIPs lists
		// it, IPv6's global unicast space.
		"0.0.0.0/1", "128.0.0.0/1", "64.0.0.0/2", "32.0.0.0/3", "16.0.0.0/4", "240.0.0.0/4", "160.0.0.0/5", "12.0.0.0/6", "2000::/3", "::/0"} {
		if !NonSecret(v) {
			t.Errorf("%q is taken for a secret", v)
		}
	}
	for _, v := range []string{"10.0.0.1", "172.17.0.2", "172.18.0.1", "192.168.1.1", "100.64.0.1", "fd12:3456::1", "fe80::1",
		"169.254.10.20", "8.8.8.9", "1.1.1.2", "8.8.8.0/24", "198.19.4.5", "255.255.255.0", "192.0.3.1", "2001:db9::1",
		// The neighbours of the networks that are everybody's.
		"140.82.111.255", "140.82.128.1", "143.55.63.1", "143.55.80.1", "185.199.107.1", "185.199.112.1", "192.30.251.9", "192.31.0.1",
		"140.82.0.0/16", "93.184.216.35", "93.184.216.0/24", "2606:50c1::1", "2a0a:a448::1", "2606:2800:220:1:248:1893:25c8:1947",
		"localhost.corp", "db.internal", "127.0.0.1:6443", "S3cretPassw0rd!", "",
		// Private space as a whole is hidden like a part of it, and a short
		// prefix length makes no network of an address (http://10.0.0.5/2).
		"10.0.0.0/8", "10.0.0.0/7", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fd00::/8", "fe80::/10", "2a01:4f8::/32",
		"10.0.0.5/2", "10.0.0.5/0", "fd12:3456::1/3"} {
		if NonSecret(v) {
			t.Errorf("%q is taken for no secret", v)
		}
	}
	s, err := Open(filepath.Join(t.TempDir(), "store.bin"), key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Exempted("127.0.0.1") || s.Exempted("10.0.0.1") {
		t.Error("Exempted doesn't follow NonSecret")
	}
}

// A request keeps its number while others are decided, so a number the
// console printed never comes to mean another request; a new request is
// announced once, a repeated one not again.
func TestApprovalNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, _ := Open(path, key(1), "c1")
	mk, _ := s.Register("S3cretPassw0rd!", marker.Password, Origin{Source: SourceFile, Ref: ".env", Rule: "assignment"})
	id := marker.FindAll(mk)[0].ID
	var told []Approval
	s.OnQueue = func(a Approval) { told = append(told, a) }
	for _, host := range []string{"a.internal", "b.internal", "a.internal", "c.internal"} {
		s.Queue(Approval{ID: id, Host: host, Position: "auth"})
	}
	if len(told) != 3 || told[0].N != 0 || told[1].N != 1 || told[2].N != 2 || told[1].Host != "b.internal" || told[1].Type != marker.Password {
		t.Fatalf("announced: %+v", told)
	}
	if a, err := s.DecideNumber(0, false); err != nil || a.Host != "a.internal" {
		t.Fatal(a, err)
	}
	if a, err := s.DecideNumber(2, true); err != nil || a.Host != "c.internal" {
		t.Fatal(a, err)
	}
	if _, err := s.DecideNumber(9, true); err == nil {
		t.Fatal("a number without a request was decided")
	}
	if !s.Approved(id, "c.internal", "auth") || s.Approved(id, "b.internal", "auth") {
		t.Fatal("the number named another request")
	}
	s.Queue(Approval{ID: id, Host: "d.internal", Position: "auth"})
	if p := s.Pending(); len(p) != 2 || p[0].N != 1 || p[1].N != 3 {
		t.Fatalf("pending: %+v", p)
	}
	s.Flush()
	// After a restart they are the same: an old question may still stand on
	// the screen, and "deny 2" takes back what was allowed then.
	s2, _ := Open(path, key(1), "c1")
	if p := s2.Pending(); len(p) != 2 || p[0].N != 1 || p[1].N != 3 {
		t.Fatalf("after a reload: %+v", p)
	}
	s2.Queue(Approval{ID: id, Host: "e.internal", Position: "auth"})
	if p := s2.Pending(); p[2].N != 4 {
		t.Fatalf("after a reload: %+v", p)
	}
	if a, err := s2.DecideNumber(2, false); err != nil || a.Host != "c.internal" || s2.Approved(id, "c.internal", "auth") {
		t.Fatalf("taking back an approval: %+v, %v", a, err)
	}
	s2.Flush()
	if s3, _ := Open(path, key(1), "c1"); s3.Approved(id, "c.internal", "auth") {
		t.Fatal("an approval that was taken back is there again")
	}
}

// A no holds for the same value, place and field until the store is closed:
// it isn't asked again but counted, whatever else is asked, and the user can
// take it back. Only the numbers the user gives decide anything.
func TestDenied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, _ := Open(path, key(1), "c1")
	mk, _ := s.Register("S3cretPassw0rd!", marker.Password, Origin{Source: SourceFile, Ref: ".env", Rule: "assignment"})
	id := marker.FindAll(mk)[0].ID
	told := 0
	s.OnQueue = func(Approval) { told++ }
	ask := func(host, pos string) bool { return s.Queue(Approval{ID: id, Host: host, Position: pos}) }
	if ask("a.internal", "auth") || told != 1 {
		t.Fatalf("the first time: told %d times", told)
	}
	s.DecideNumber(0, false)
	for range 5 {
		if !ask("a.internal", "auth") {
			t.Fatal("asked again after a no")
		}
	}
	if d := s.Denied(); told != 1 || len(s.Pending()) != 0 || len(d) != 1 || d[0].N != 0 || d[0].Count != 6 || s.Approved(id, "a.internal", "auth") {
		t.Fatalf("after a no: told %d times, pending %+v, denied %+v", told, s.Pending(), d)
	}
	// Another field, another place, another value: these are other questions.
	mk2, _ := s.Register("An0therPassw0rd!", marker.Password, Origin{Source: SourceFile, Ref: ".env", Rule: "assignment"})
	if ask("a.internal", "body") || ask("b.internal", "auth") || s.Queue(Approval{ID: marker.FindAll(mk2)[0].ID, Host: "a.internal", Position: "auth"}) || told != 4 {
		t.Fatalf("the no covers what it wasn't given for: told %d times", told)
	}
	// No number of repetitions approves one.
	for range 50 {
		ask("a.internal", "body")
	}
	if s.Approved(id, "a.internal", "body") || len(s.Allowed()) != 0 {
		t.Fatal("approved by asking often")
	}
	// Taken back, and taken back again.
	if a, err := s.DecideNumber(0, true); err != nil || a.Count != 6 || !s.Approved(id, "a.internal", "auth") || len(s.Denied()) != 0 {
		t.Fatalf("a no that is taken back: %+v, %v", a, err)
	}
	if _, err := s.DecideNumber(0, false); err != nil || s.Approved(id, "a.internal", "auth") || len(s.Allowed()) != 0 || !ask("a.internal", "auth") {
		t.Fatalf("a yes that is taken back: %v", err)
	}
	// It holds for this session only; what waits then is asked anew, once.
	s.Flush()
	s2, _ := Open(path, key(1), "c1")
	var again []Approval
	s2.OnQueue = func(a Approval) { again = append(again, a) }
	for range 3 {
		if s2.Queue(Approval{ID: id, Host: "a.internal", Position: "auth"}) || s2.Queue(Approval{ID: id, Host: "b.internal", Position: "auth"}) {
			t.Fatal("a no of an earlier session holds")
		}
	}
	if len(again) != 2 || again[0].Host != "a.internal" || again[1].Host != "b.internal" || again[1].N != 2 || again[1].Count != 2 {
		t.Fatalf("asked in the next session: %+v", again)
	}
}

// A vendor's key stays a secret, and the refusal says why. Anything else
// can be exempted.
func TestExemptRefusals(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "store.bin"), key(1), "c1")
	idOf := func(mk string, err error) string {
		if err != nil {
			t.Fatal(err)
		}
		return marker.FindAll(mk)[0].ID
	}
	vendor := idOf(s.Register("sk-vendor-key-000000000000", marker.APIKey, Origin{Source: SourceFile, Ref: "vendor:anthropic", Rule: "vendor-key"}))
	found := idOf(s.Register("blue", marker.Password, Origin{Source: SourceFile, Ref: ".env", Rule: "discover"}))
	own := idOf(s.Register(strings.Repeat("01", 32), marker.Declared, Origin{Source: SourceFile, Rule: KeyRule}))
	if err := s.Exempt(own); err == nil || s.Exempted(strings.Repeat("01", 32)) {
		t.Errorf("the store's own key: %v", err)
	}
	if err := s.Exempt(vendor); err == nil || !strings.Contains(err.Error(), "vendor") {
		t.Errorf("a vendor's key: %v", err)
	}
	if err := s.Exempt(found); err != nil || !s.Exempted("blue") {
		t.Errorf("a value found in a file: %v", err)
	}
}

// The password of a URL is read without its escapes, once for each time they were made, and
// nothing else is: not a URL as a whole, nor text that only looks like an escape.
func TestAsRead(t *testing.T) {
	for _, c := range []struct{ rule, value, want string }{
		{"url-password", "Zq7%2FkP2m%21x", "Zq7/kP2m!x"},
		{"url-password", "Zq7+kP2m", "Zq7+kP2m"},
		{"url-password", "Zq7%kP2m%2F", "Zq7%kP2m%2F"}, // no program reads this one
		{Escaped + "url-password", "Zq7%252FkP2m", "Zq7/kP2m"},
		{"assignment", "Zq7%2FkP2m", "Zq7%2FkP2m"},
		{"decoded/url-password", "https%3A%2F%2Fapp%3AZq7", "https%3A%2F%2Fapp%3AZq7"},
		{"url-password", "https://app:Zq7%2FkP2m@db", "https://app:Zq7%2FkP2m@db"},
	} {
		if got := AsRead(c.rule, c.value); got != c.want {
			t.Errorf("%s: %q is read as %q", c.rule, c.value, got)
		}
	}
}

// A store from before the tests were read as they are: what only a rule found in a
// test's file is matched nowhere, its marker still resolves, and another file that has
// it makes it known again. What the user declared, what the sandbox moved and what a
// file outside the tests had stay as they are.
func TestUnlearn(t *testing.T) {
	st := openStore(t, filepath.Join(t.TempDir(), "store.bin"))
	reg := func(v string, typ marker.Type, o Origin) string {
		t.Helper()
		mk, err := st.Register(v, typ, o)
		if err != nil {
			t.Fatal(err)
		}
		return marker.FindAll(mk)[0].ID
	}
	inTest := Origin{Source: SourceFile, Ref: "tests/a_test.py", Rule: "assignment"}
	fixture := reg("Xk9mQ2pLw7Zt", marker.Password, inTest)
	settings := reg("Rr8wQ1zzKp4v", marker.Password, Origin{Source: SourceFile, Ref: "config/app.yml", Rule: "assignment"})
	declared := reg("Hh3kT9vvBn2c", marker.Declared, Origin{Source: SourceFile, Ref: "declared"})
	found := reg("Jj7dW4ssLm8q", marker.Declared, Origin{Source: SourceFile, Ref: "tests/appsettings.json", Rule: "discover", Key: "Password"})
	moved := reg("Ss5gN8ccVx1f", marker.Password, inTest)
	st.MatchEverywhere(moved, AsWord)
	answered := reg("Bb6nR3ttYc9d", marker.Token, Origin{Source: SourceResponse, Ref: "tests/a_test.py", Rule: "assignment"})

	shown := func(ref string) bool { return strings.HasPrefix(ref, "tests/") }
	if n := st.Unlearn(shown); n != 2 {
		t.Errorf("Unlearn made %d values stale, want 2", n)
	}
	for id, want := range map[string]bool{fixture: true, found: true, settings: false, declared: false, moved: false, answered: false} {
		e, ok := st.Lookup(id)
		if !ok || e.Stale != want {
			t.Errorf("%s (%s): stale %v, want %v", e.Value, e.Ref, e.Stale, want)
		}
	}
	if n := st.Unlearn(shown); n != 0 {
		t.Errorf("a second Unlearn made %d values stale", n)
	}
	// A file outside the tests has it too: known again, as if it were new.
	reg("Xk9mQ2pLw7Zt", marker.Password, Origin{Source: SourceFile, Ref: "config/app.yml", Rule: "assignment"})
	if e, _ := st.Lookup(fixture); e.Stale || e.Unmatched {
		t.Errorf("found again outside the tests, the value is %+v", e)
	}
}
