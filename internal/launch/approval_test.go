package launch

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// A host-wide approval (base64 markers in request bodies) names no value:
// its console line says what approving it allows, and that it covers only
// the host's own values.
func TestDescribeApproval(t *testing.T) {
	got := describeApproval(3, store.Approval{Host: "k8s.example", Position: "body-base64", Count: 2, Reason: "r"})
	if !strings.HasPrefix(got, "3: ") || !strings.Contains(got, "base64 markers in request bodies") || !strings.Contains(got, "k8s.example") ||
		!strings.Contains(got, "only k8s.example's own values") {
		t.Errorf("host-wide: %q", got)
	}
	got = describeApproval(0, store.Approval{ID: "abc", Type: "token", Source: "file", Rule: "x", Host: "h", Position: "auth", Count: 1, Reason: "r"})
	if got != "0: a token value (from file x) to h in the auth field, 1 time(s): r" {
		t.Errorf("marker: %q", got)
	}
	// A client certificate's use toward a host its key isn't bound to: the
	// line says it is a certificate presented in a handshake, not a value
	// in a field.
	got = describeApproval(1, store.Approval{ID: "abc", Type: "privatekey", Source: "file", Host: "h", Position: "client-cert", Count: 2, Reason: "r"})
	if got != "1: present the client certificate of a mounted file (key abc) to h in the TLS handshake, 2 time(s): r" {
		t.Errorf("client certificate: %q", got)
	}
	// Signing: the key signs requests, its secret goes nowhere.
	got = describeApproval(2, store.Approval{ID: "abc", Type: "apikey", Source: "response", Host: "h", Position: "sigv4", Count: 1, Reason: "r"})
	if got != "2: sign requests to h with the AWS key whose secret has marker abc (from response; the secret itself is not sent), 1 time(s): r" {
		t.Errorf("signing: %q", got)
	}
}
