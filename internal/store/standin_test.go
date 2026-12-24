package store

import (
	"encoding/base64"
	"path/filepath"
	"reflect"
	"testing"
)

// A stand-in survives a reload, so the next launch writes the same one;
// one for the same certificate replaces it.
func TestStandinPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Standin("cert1"); ok {
		t.Fatal("a stand-in in an empty store")
	}
	s.AddStandin(Standin{Cert: "cert1", Key: "key1", CertPEM: "c-old", KeyPEM: "k-old"})
	s.AddStandin(Standin{Cert: "cert1", Key: "key1", CertPEM: "c", KeyPEM: "k", Hosts: []string{"h"}})
	s.AddStandin(Standin{Cert: "cert2", Key: "key2", CertPEM: "c2", KeyPEM: "k2"})
	s.AddDataStandin(Standin{Pub: "pub1", PubPEM: "p", KeyPEM: "k"})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := r.Standin("cert1")
	if want := (Standin{Cert: "cert1", Key: "key1", CertPEM: "c", KeyPEM: "k", Hosts: []string{"h"}}); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("after a reload: %+v %v, want %+v", got, ok, want)
	}
	if n := len(r.Standins()); n != 2 {
		t.Fatalf("%d stand-ins after a reload, want 2", n)
	}
	if all := r.AllStandins(); len(all) != 3 || !reflect.DeepEqual(all[2], Standin{Pub: "pub1", PubPEM: "p", KeyPEM: "k", Data: true}) {
		t.Fatalf("a workspace file's after a reload: %+v", all)
	}
}

// A certificate or key is kept as detection found it: PEM, or the base64
// of PEM a kubeconfig's *-data field holds. PEMValue gives the PEM of
// either, and nothing for anything else.
func TestPEMValue(t *testing.T) {
	p := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
	for _, tc := range []struct{ in, want string }{
		{p, p},
		{base64.StdEncoding.EncodeToString([]byte(p + "\n")), p + "\n"},
		{base64.RawStdEncoding.EncodeToString([]byte(p)), p},
		{"c2VjcmV0LXRva2Vu", ""},
		{"not base64", ""},
	} {
		if got := string(PEMValue(tc.in)); got != tc.want {
			t.Errorf("PEMValue(%.20q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// An alias is kept both ways and survives a reload; a marker has one
// alias, an alias one marker, and exempting the value drops it.
func TestAliasPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := s.SetAlias("id1", "198.19.0.7"); !ok || a != "198.19.0.7" {
		t.Fatalf("SetAlias = %q, %v", a, ok)
	}
	if a, ok := s.SetAlias("id1", "198.19.0.8"); !ok || a != "198.19.0.7" {
		t.Errorf("a second alias for one marker: %q, %v", a, ok)
	}
	if _, ok := s.SetAlias("id2", "198.19.0.7"); ok {
		t.Error("one alias given to two markers")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := r.Alias("id1"); !ok || a != "198.19.0.7" {
		t.Errorf("after a reload: Alias = %q, %v", a, ok)
	}
	if id, ok := r.AliasID("198.19.0.7"); !ok || id != "id1" {
		t.Errorf("after a reload: AliasID = %q, %v", id, ok)
	}
	mk, _ := r.Register("10.1.2.3", "ip", Origin{Source: SourceSandbox})
	id := mk[len("__redacted_ip_") : len(mk)-2]
	r.SetAlias(id, "198.19.0.9")
	if err := r.Exempt(id); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.AliasID("198.19.0.9"); ok {
		t.Error("an exempted value's alias is still found")
	}
}

// A signing key's parts and a signed name survive a reload. A key from a
// mounted file is not replaced by one that isn't.
func TestKeyPairPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.bin")
	s, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	mounted := KeyPair{KeyID: "id1", Secret: "s1", Token: "t1", Ref: "/home/sandbox/.aws/credentials", Mounted: true}
	s.AddKeyPair(KeyPair{KeyID: "id1", Secret: "old", Ref: ".env"})
	s.AddKeyPair(mounted)
	s.AddKeyPair(KeyPair{KeyID: "id1", Secret: "other", Ref: ".env"})
	s.AddKeyPair(KeyPair{KeyID: "id2", Secret: "s2", Ref: "sts.test"})
	s.AddKeyPair(KeyPair{KeyID: "id2", Secret: "s3", Ref: "sts.test"})
	s.SetSignedName("eks.test", "prod")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path, key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := r.KeyPair("id1"); !ok || got != mounted {
		t.Fatalf("after a reload: %+v %v, want %+v", got, ok, mounted)
	}
	if got, _ := r.KeyPair("id2"); got.Secret != "s3" {
		t.Fatalf("a key that isn't mounted is replaced by the later one: %+v", got)
	}
	if _, ok := r.KeyPair("id3"); ok {
		t.Fatal("a key nobody recorded")
	}
	if n, ok := r.SignedName("eks.test"); !ok || n != "prod" {
		t.Fatalf("signed name after a reload: %q %v", n, ok)
	}
}

// A key issued under a mounted key signs unasked as long as its chain ends
// at one; nothing an unrelated answer says takes its place. A new launch
// starts with no key mounted and no chain.
func TestKeyPairChain(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store.bin"), key(1), "c1")
	if err != nil {
		t.Fatal(err)
	}
	s.AddKeyPair(KeyPair{KeyID: "root", Secret: "s0", Mounted: true})
	s.AddKeyPair(KeyPair{KeyID: "role", Secret: "s1", Under: "root"})
	s.AddKeyPair(KeyPair{KeyID: "role2", Secret: "s2", Under: "role"})
	s.AddKeyPair(KeyPair{KeyID: "loose", Secret: "s3"})
	s.AddKeyPair(KeyPair{KeyID: "orphan", Secret: "s4", Under: "loose"})
	s.AddKeyPair(KeyPair{KeyID: "loop", Secret: "s5", Under: "loop"})
	s.AddKeyPair(KeyPair{KeyID: "role", Secret: "other"}) // an answer from anywhere
	s.SetSignedName("eks.test", "prod")
	for id, want := range map[string]bool{"root": true, "role": true, "role2": true, "loose": false, "orphan": false, "loop": false, "none": false} {
		if got := s.KeySignsUnasked(id); got != want {
			t.Errorf("%s signs unasked: %v, want %v", id, got, want)
		}
	}
	if p, _ := s.KeyPair("role"); p.Secret != "s1" {
		t.Fatalf("an issued key was replaced: %+v", p)
	}
	s.ResetMounted()
	for _, id := range []string{"root", "role", "role2"} {
		if s.KeySignsUnasked(id) {
			t.Errorf("%s signs unasked after a new launch", id)
		}
	}
	if p, ok := s.KeyPair("role"); !ok || p.Secret != "s1" || p.Under != "" {
		t.Fatalf("after a new launch the pair stays, without its chain: %+v %v", p, ok)
	}
	if _, ok := s.SignedName("eks.test"); ok {
		t.Fatal("a signed name outlived the launch")
	}
}
