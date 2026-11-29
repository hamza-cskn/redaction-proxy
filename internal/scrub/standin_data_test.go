package scrub

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// redactFile is a workspace file as the projector redacts it.
func redactFile(t *testing.T, eng *detect.Engine, name, in string) string {
	t.Helper()
	res, err := eng.Redact(in, detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: name})
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

// A certificate and its key in workspace files of their own are projected
// as a dummy pair that still matches, self-signed and never among the
// stand-ins the proxy presents; a Secret manifest holding the same pair in
// base64 gets the same key. Each goes back to the marker it stood for.
func TestDataStandins(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, certPEM, keyPEM, k := clusterPKI(t)
	manifest := "kind: Secret\ndata:\n  tls.crt: " + b64(certPEM) + "\n  tls.key: " + b64(keyPEM) + "\n"
	doc, _ := json.Marshal(map[string]string{"cert": certPEM, "key": keyPEM})
	in := map[string]string{"tls.crt": certPEM, "tls.key": keyPEM, "secret.yaml": manifest, "conf.json": string(doc)}
	red, out := map[string]string{}, map[string]string{}
	for _, f := range []string{"tls.crt", "tls.key", "secret.yaml", "conf.json"} {
		red[f] = redactFile(t, eng, f, in[f])
		var err error
		if out[f], err = sd.Data(red[f]); err != nil {
			t.Fatal(err)
		}
		assertNoKeyMaterial(t, out[f], k)
		// From the certificate's public key on: its start is dates and
		// structure any certificate made today shares.
		testkit.AssertNoLeak(t, out[f], f, certPEM[600:640], b64(certPEM)[800:840])
		if len(marker.FindAll(out[f])) != 0 {
			t.Errorf("%s keeps a marker:\n%s", f, out[f])
		}
		if got := StandinMarkers(st, out[f]); got != red[f] {
			t.Errorf("%s doesn't come back as its markers:\n%s\nwant\n%s", f, got, red[f])
		}
	}
	pair, err := tls.X509KeyPair([]byte(out["tls.crt"]), []byte(out["tls.key"]))
	if err != nil {
		t.Fatalf("the files don't load as a pair: %v", err)
	}
	c, _ := x509.ParseCertificate(pair.Certificate[0])
	if c.CheckSignatureFrom(c) != nil && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		t.Errorf("the stand-in is not self-signed")
	}
	field := func(name string) []byte {
		v := out["secret.yaml"][strings.Index(out["secret.yaml"], name+": ")+len(name)+2:]
		b, err := base64.StdEncoding.DecodeString(v[:strings.IndexByte(v, '\n')])
		if err != nil {
			t.Fatalf("%s is not base64: %v", name, err)
		}
		return b
	}
	if _, err := tls.X509KeyPair(field("tls.crt"), field("tls.key")); err != nil {
		t.Errorf("the manifest's pair doesn't load: %v", err)
	}
	if _, err := tls.X509KeyPair([]byte(out["tls.crt"]), field("tls.key")); err != nil {
		t.Errorf("the manifest's key doesn't match the file's certificate: %v", err)
	}
	var j map[string]string
	if err := json.Unmarshal([]byte(out["conf.json"]), &j); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair([]byte(j["cert"]), []byte(j["key"])); err != nil {
		t.Errorf("the JSON document's pair doesn't load: %v", err)
	}
	if n := len(st.Standins()); n != 0 {
		t.Errorf("%d workspace stand-ins are among those the proxy presents", n)
	}
	// The same file again gets the same stand-in.
	if again, _ := sd.Data(red["tls.key"]); again != out["tls.key"] {
		t.Errorf("the stand-in changed")
	}

	// What kubectl create secret tls sends: base64 of each file as read.
	// The certificate's stand-in is that file's alone and no value is its
	// base64, so it becomes base64 of the PEM value's marker; the key's is
	// the manifest's too, whose value is base64 already.
	body := `{"data":{"tls.crt":"` + b64(out["tls.crt"]) + `","tls.key":"` + b64(out["tls.key"]) + `"}}`
	keyB64, _ := st.Lookup(markerID(t, st, b64(keyPEM)))
	want := `{"data":{"tls.crt":"` + b64(red["tls.crt"]) + `","tls.key":"` + keyB64.Marker() + `"}}`
	if got := StandinMarkers(st, body); got != want {
		t.Errorf("a body with the files in base64 became\n%s\nwant\n%s", got, want)
	}
}

// The same key written another way (PKCS#8 next to PKCS#1) keeps its
// marker: a stand-in key stands for one PEM value. A key the proxy can't
// parse keeps its marker too.
func TestDataStandinOneValue(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, _, keyPEM, k := clusterPKI(t)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	other := string(pem.EncodeToMemory(&pem.Block{Type: pkcs8Label, Bytes: p8}))
	first, _ := sd.Data(redactFile(t, eng, "a.key", keyPEM))
	red := redactFile(t, eng, "b.key", other)
	second, _ := sd.Data(red)
	if len(marker.FindAll(first)) != 0 || second != red {
		t.Errorf("want a stand-in, then the marker:\n%s\n%s", first, second)
	}
	if got := StandinMarkers(st, first); got != redactFile(t, eng, "a.key", keyPEM) {
		t.Errorf("the stand-in came back as %s", got)
	}
}

// A certificate and its key mounted as files of their own become a pair
// the proxy presents, as when one file holds both.
func TestStandinsAcrossFiles(t *testing.T) {
	eng, st, sd, _ := standinSetup(t)
	_, certPEM, keyPEM, k := clusterPKI(t)
	crt, _ := File("client.crt", []byte(certPEM), eng)
	key, _ := File("client.key", []byte(keyPEM), eng)
	sd.Peers = []string{string(crt), string(key)}
	gotCert, placed, err := sd.Apply(string(crt))
	if err != nil || len(placed) != 1 {
		t.Fatalf("the certificate's file: %v, %d pairs", err, len(placed))
	}
	gotKey, placed, err := sd.Apply(string(key))
	if err != nil || len(placed) != 1 {
		t.Fatalf("the key's file: %v, %d pairs", err, len(placed))
	}
	assertNoKeyMaterial(t, gotCert+gotKey, k)
	if _, err := tls.X509KeyPair([]byte(gotCert), []byte(gotKey)); err != nil {
		t.Fatalf("the files don't load as a pair: %v", err)
	}
	sds := st.Standins()
	if len(sds) != 1 || sds[0].Cert != markerID(t, st, certPEM) || sds[0].Key != markerID(t, st, keyPEM) {
		t.Errorf("want one stand-in for the real pair: %+v", sds)
	}
}
