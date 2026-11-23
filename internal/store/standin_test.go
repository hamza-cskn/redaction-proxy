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
