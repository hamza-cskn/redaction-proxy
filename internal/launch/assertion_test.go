package launch

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A mounted service account's JSON and a mounted key of its own (a GitHub
// App's) reach the sandbox with a stand-in key a program signs with. The
// service account's values are bound, for signing, to the host its file
// names; the key of its own is bound to none, so the user is asked. The
// key of a client certificate's pair is no such key.
func TestScrubAllSigningKeys(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	_, certPEM, keyPEM, _ := clientPKI(t)
	_, _, saPEM, k := clientPKI(t)
	_, _, appPEM, app := clientPKI(t)
	sa, _ := json.Marshal(map[string]string{"type": "service_account", "private_key_id": testkit.Entropy(40, 3), "private_key": saPEM,
		"client_email": "deployer@acme-prod.iam.example.com", "token_uri": "https://oauth2.googleapis.com/token"})
	files := map[string]string{"sa.json": string(sa), "app.pem": appPEM, "client.crt": certPEM, "client.key": keyPEM}
	cfg := Config{StateDir: state, Mounts: map[string]string{}}
	for name, text := range files {
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)
		cfg.Mounts["/home/sandbox/"+name] = filepath.Join(dir, name)
	}
	sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	copyOf := func(name string) string {
		b, _ := os.ReadFile(sc.files["/home/sandbox/"+name])
		return string(b)
	}
	signs := func(value string) []string {
		var hosts []string
		for _, e := range st.Entries() {
			if strings.TrimSpace(e.Value) == strings.TrimSpace(value) {
				for _, b := range st.Bindings(e.ID) {
					if b.Position == "jwt-sign" {
						hosts = append(hosts, b.Host)
					}
				}
			}
		}
		return hosts
	}
	standinKey := func(text string) bool {
		b, _ := pem.Decode([]byte(text))
		if b == nil {
			return false
		}
		_, err := x509.ParsePKCS1PrivateKey(b.Bytes) // as the real one is
		return err == nil
	}

	var got map[string]string
	if err := json.Unmarshal([]byte(copyOf("sa.json")), &got); err != nil {
		t.Fatal(err)
	}
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	testkit.AssertNoKeyMaterial(t, copyOf("sa.json"), "the sandbox's service account", x509.MarshalPKCS1PrivateKey(k), p8, k.D.Bytes())
	if !standinKey(got["private_key"]) || !strings.HasSuffix(got["client_email"], "@"+standin.EmailDomain) {
		t.Fatalf("the sandbox's service account: %v", got)
	}
	if h := signs(saPEM); len(h) != 1 || h[0] != "oauth2.googleapis.com" {
		t.Errorf("the service account's key signs for %v", h)
	}
	if h := signs("deployer@acme-prod.iam.example.com"); len(h) != 1 || h[0] != "oauth2.googleapis.com" {
		t.Errorf("the service account's name goes into assertions for %v", h)
	}
	p8, _ = x509.MarshalPKCS8PrivateKey(app)
	testkit.AssertNoKeyMaterial(t, copyOf("app.pem"), "the sandbox's app key", x509.MarshalPKCS1PrivateKey(app), p8, app.D.Bytes())
	if h := signs(appPEM); !standinKey(copyOf("app.pem")) || len(h) != 0 {
		t.Errorf("the app's key signs for %v; the sandbox has\n%s", h, copyOf("app.pem"))
	}
	if h := signs(keyPEM); len(h) != 0 {
		t.Errorf("the key of a client certificate signs for %v", h)
	}
}
