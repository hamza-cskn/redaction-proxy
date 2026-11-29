package launch

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The sandbox's copy of a kubeconfig has no CA or client-certificate
// field (kubectl would reject a marker where base64 belongs); the real
// file's CAs go to the proxy.
func TestKubeSandboxCopy(t *testing.T) {
	ca := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	caData := base64.StdEncoding.EncodeToString([]byte(ca))
	real := "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + caData + "\n    server: https://k8s.test:6443\n  name: c\n" +
		"users:\n- name: tok\n  user:\n    token: secret-token\n- name: cert\n  user:\n    client-certificate-data: QUJD\n    client-key-data: REVG\n"
	scrubbed := strings.NewReplacer("secret-token", "__redacted_token_0123456789abcdef0123456789abcdef__",
		"REVG", "__redacted_privatekey_0123456789abcdef0123456789abcdef__").Replace(real)
	copy, cas, dropped := kubeSandboxCopy([]byte(scrubbed), []byte(real), nil)
	got := string(copy)
	for _, f := range []string{"certificate-authority", "client-certificate", "client-key", "privatekey"} {
		if strings.Contains(got, f) {
			t.Errorf("the copy keeps %s:\n%s", f, got)
		}
	}
	if !strings.Contains(got, "server: https://k8s.test:6443") || !strings.Contains(got, "token: __redacted_token_") {
		t.Fatalf("the copy lost the server or the token:\n%s", got)
	}
	if dropped != 3 || len(cas) != 1 || cas[0] != ca {
		t.Fatalf("dropped %d, cas %q", dropped, cas)
	}
}

// A client-certificate or client-key line stays only when it holds a
// placed stand-in's half, quoted or not: any other value, such as a key
// detection missed, goes, as on main.
func TestKubeSandboxCopyKeepsStandins(t *testing.T) {
	sd := store.Standin{Cert: "c", Key: "k", CertPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		KeyPEM: testkit.PrivateKey("", "BBBB") + "\n"}
	other := testkit.PrivateKey("", "CCCC") + "\n"
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	scrubbed := "clusters:\n- cluster:\n    server: https://k8s.test:6443\n  name: c\nusers:\n" +
		"- name: a\n  user:\n    client-certificate-data: " + b64(sd.CertPEM) + "\n    client-key-data: \"" + b64(sd.KeyPEM) + "\"\n" +
		"- name: b\n  user:\n    client-key-data: " + b64(other) + "\n    client-certificate: /etc/cert.pem\n"
	copy, _, dropped := kubeSandboxCopy([]byte(scrubbed), []byte(scrubbed), []store.Standin{sd})
	got := string(copy)
	if !strings.Contains(got, "client-certificate-data: "+b64(sd.CertPEM)+"\n") || !strings.Contains(got, "client-key-data: \""+b64(sd.KeyPEM)+"\"\n") {
		t.Errorf("the stand-in lines are gone:\n%s", got)
	}
	if strings.Contains(got, b64(other)) || strings.Contains(got, "/etc/cert.pem") || dropped != 2 {
		t.Errorf("dropped %d; the copy keeps what is no stand-in:\n%s", dropped, got)
	}
}

// A dropped field goes with the lines its value continues on: a folded or
// literal block (client-key-data: >-), or a plain value wrapped over
// deeper lines. Detection takes such a value in pieces, if at all.
func TestKubeSandboxCopyDropsContinuationLines(t *testing.T) {
	key := testkit.Entropy(180, 7)
	in := "clusters:\n- cluster:\n    certificate-authority-data: |\n      " + key[:60] + "\n\n      " + key[60:120] + "\n    server: https://k:6443\n  name: c\n" +
		"users:\n- name: u\n  user:\n    client-certificate-data: " + key[:60] + "\n      " + key[60:120] + "\n" +
		"    client-key-data: >-\n      " + key[:60] + "\n      " + key[60:120] + "\n      " + key[120:] + "\n\n    token: t\n"
	copy, _, dropped := kubeSandboxCopy([]byte(in), []byte(in), nil)
	want := "clusters:\n- cluster:\n    server: https://k:6443\n  name: c\nusers:\n- name: u\n  user:\n\n    token: t\n"
	if string(copy) != want || dropped != 3 {
		t.Fatalf("dropped %d:\n%s", dropped, copy)
	}
}
