package detect

import (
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
		// An IPv6 address that ends in an IPv4 one is judged as a whole.
		"bind ::ffff:127.0.0.1 ok",
		"http://[::ffff:192.0.2.1]:8080/health",
		// Addresses everyone knows: resolvers, examples, broadcast,
		// multicast, the clouds' metadata service.
		"nameserver 8.8.8.8\nnameserver 8.8.4.4\nnameserver 1.1.1.1\nnameserver 1.0.0.1\n",
		"dns: [9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220]",
		"nameserver 2001:4860:4860::8888\nnameserver 2606:4700:4700::1111\n",
		"resolver 1.1.1.1 8.8.8.8 valid=300s;",
		"req.Header.Set(\"X-Forwarded-For\", \"192.0.2.2, 198.51.100.9, 203.0.113.7\")",
		"server 2001:db8::1 ok",
		"allow 192.0.2.0/24;",
		"broadcast 255.255.255.255",
		"mdns 224.0.0.251:5353 and [ff02::fb]:5353",
		"curl http://169.254.169.254/latest/meta-data/",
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

// What is somebody's own network stays a secret, next to an address
// everyone knows too.
func TestPrivateAddressesStaySecrets(t *testing.T) {
	e := engines(t)()
	for _, c := range []struct{ text, ip string }{
		{"nameserver 10.0.0.2\nnameserver 8.8.8.8\n", "10.0.0.2"},
		{"dns: [192.168.1.1, 1.1.1.1]", "192.168.1.1"},
		{"gateway 172.17.0.2", "172.17.0.2"},
		{"upstream 100.64.0.1", "100.64.0.1"},
		{"metadata 169.254.170.2", "169.254.170.2"},
		{"inet6 fe80::1c2f:3aff:fe4b:5d6e", "fe80::1c2f:3aff:fe4b:5d6e"},
		{"netmask 255.255.255.0", "255.255.255.0"},
		{"dns 8.8.8.9", "8.8.8.9"},
		{"x 64:ff9b::192.0.2.33 y", "64:ff9b::192.0.2.33"},
		{"x ::ffff:10.0.0.1 y", "::ffff:10.0.0.1"},
	} {
		fs := e.Scan(c.text, ProfileDefault)
		if len(fs) != 1 || fs[0].Value != c.ip || fs[0].Type != marker.IP {
			t.Errorf("%q: %s, want %s", c.text, describe(fs), c.ip)
		}
	}
}

// A store from before holds such a value: it is no longer matched, so the
// sandbox's own 127.0.0.1 is not masked or alarmed. Its marker stays valid.
// A declaration doesn't make one a secret either.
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
	if got, hits := e.MaskKnown("ping localhost"); got != "ping localhost" || len(hits) != 0 {
		t.Errorf("a declared localhost is matched: %q", got)
	}
}
