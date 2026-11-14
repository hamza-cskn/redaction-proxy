package store

import (
	"bytes"
	"os"
	"path/filepath"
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

// Stand-ins and upstream CAs survive a restart, so the next launch writes
// the same stand-in and the proxy trusts the same CAs.
func TestStandinsPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	sd := Standin{Cert: "c", Key: "k", CertPEM: "cert", KeyPEM: "key"}
	s.AddStandin(Standin{Cert: "c", Key: "old"})
	s.AddStandin(sd) // replaces the one for the same certificate
	s.TrustUpstream("ca")
	s.TrustUpstream("ca")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s2.Standin("c"); !ok || got != sd || len(s2.Standins()) != 1 {
		t.Errorf("stand-ins after reload: %+v", s2.Standins())
	}
	if cas := s2.UpstreamCAs(); len(cas) != 1 || cas[0] != "ca" {
		t.Errorf("upstream CAs after reload: %q", cas)
	}
}

// Resetting forgets the trusted CAs, and the store remembers that.
func TestResetUpstream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, _ := Open(path, key(1), "c1")
	s.TrustUpstream("ca")
	s.Flush()
	s.ResetUpstream()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(path, key(1), "c1")
	if cas := s2.UpstreamCAs(); len(cas) != 0 {
		t.Errorf("upstream CAs after a reset: %q", cas)
	}
}
