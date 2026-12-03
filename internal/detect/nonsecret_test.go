package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Values that are no secrets by their nature (store.NonSecret) are not
// found, not registered and get no stand-in, whatever points at them.
func TestNonSecretValuesAreNotDetected(t *testing.T) {
	for _, text := range []string{
		"server: https://127.0.0.1:6443",
		"listen 0.0.0.0:8080 and [::]:8080",
		"http://[::1]:8080/",
		"allow 127.0.0.1/8;",
		"gateway 172.17.0.1",
		"DB_PASSWORD=localhost",
		`{"password": "localhost"}`,
		"aG9zdDogMTI3LjAuMC4xCnBvcnQ6IDY0NDMK", // base64 of "host: 127.0.0.1\nport: 6443\n"
	} {
		e := engines(t)()
		if fs := e.Scan(text, ProfileSecretHeavy); len(fs) != 0 {
			t.Errorf("%q: found %+v", text, fs)
		}
		res, err := e.Redact(text, ProfileSecretHeavy, store.Origin{Source: store.SourceSandbox})
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != text || len(e.store.Entries()) != 0 {
			t.Errorf("%q: redacted to %q, %d values registered", text, res.Text, len(e.store.Entries()))
		}
	}
	e := engines(t)()
	res, err := e.RedactAs("localhost", marker.Hostname, "test", store.Origin{Source: store.SourceSandbox})
	if err != nil || res.Text != "localhost" || len(e.store.Entries()) != 0 {
		t.Errorf("RedactAs: %q, %v, %d values registered", res.Text, err, len(e.store.Entries()))
	}
}

// A store from before holds such a value: it is no longer matched, so the
// sandbox's own 127.0.0.1 is not masked or alarmed. Its marker stays valid.
// A value the user declared is matched whatever it is.
func TestNonSecretValuesInAnOldStoreAreNotMatched(t *testing.T) {
	e := engines(t)()
	o := store.Origin{Source: store.SourceFile, Ref: "kubeconfig"}
	var mks []string
	for _, v := range []string{"127.0.0.1", "localhost", "172.17.0.1", "0.0.0.0", "10.20.30.40"} {
		typ := marker.IP
		if v == "localhost" {
			typ = marker.Hostname
		}
		mk, err := e.store.Register(v, typ, o)
		if err != nil {
			t.Fatal(err)
		}
		mks = append(mks, mk)
	}
	text := "curl http://127.0.0.1:8080 localhost 172.17.0.1 0.0.0.0 10.20.30.40"
	got, hits := e.MaskKnown(text)
	if want := "curl http://127.0.0.1:8080 localhost 172.17.0.1 0.0.0.0 " + mks[4]; got != want || len(hits) != 1 {
		t.Errorf("MaskKnown: %q, %d hits; want %q", got, len(hits), want)
	}
	if fs := e.Scan("bind 127.0.0.1", ProfileDefault); len(fs) != 0 {
		t.Errorf("Scan: %+v", fs)
	}
	if !e.store.Registered(marker.FindAll(mks[0])[0].ID) {
		t.Error("the old marker is gone")
	}
	if _, err := e.store.Register("localhost", marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.MaskKnown("ping localhost"); strings.Contains(got, "localhost") {
		t.Errorf("a declared value is not matched: %q", got)
	}
}
