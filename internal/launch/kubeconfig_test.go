package launch

import (
	"encoding/base64"
	"strings"
	"testing"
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
	copy, cas, dropped := kubeSandboxCopy([]byte(scrubbed), []byte(real))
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
