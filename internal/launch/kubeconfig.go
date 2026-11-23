package launch

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/store"
)

var (
	kubeCARE = regexp.MustCompile(`(?m)^[ \t]*certificate-authority-data:[ \t]*["']?([A-Za-z0-9+/=]+)`)
	// Fields the sandbox's copy of a kubeconfig goes without, whole lines:
	//   - the cluster's CA: the gateway presents the proxy's certificate,
	//     which the sandbox's system roots trust; the proxy checks the real
	//     server against the real CA (upstream trust);
	//   - client certificates and keys, but for a stand-in pair the scrub
	//     wrote (scrub.Standins), which the proxy swaps for the real one: a
	//     marker in a *-data field isn't base64, which would make kubectl
	//     reject the whole file, and a path names a file the sandbox
	//     needn't have.
	kubeDropRE = regexp.MustCompile(`(?m)^[ \t]*(certificate-authority|client-certificate|client-key)(-data)?:[ \t]*(.*)(?:\n|$)`)
)

// isKubeconfig reports whether b looks like a kubeconfig.
func isKubeconfig(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "clusters:") && strings.Contains(s, "server:")
}

// kubeSandboxCopy returns the sandbox's copy of a kubeconfig (scrubbed is
// the redacted file, with the stand-ins placed) and the clusters' CAs from
// the real one (PEM). A client-certificate-data or client-key-data line
// stays only when its value is exactly the base64 of a placed stand-in's
// half; anything else, which detection may have missed, goes.
func kubeSandboxCopy(scrubbed, real []byte, placed []store.Standin) (copy []byte, cas []string, dropped int) {
	for _, m := range kubeCARE.FindAllSubmatch(real, -1) {
		if pem, err := base64.StdEncoding.DecodeString(string(m[1])); err == nil && strings.Contains(string(pem), "BEGIN CERTIFICATE") {
			cas = append(cas, string(pem))
		}
	}
	copy = kubeDropRE.ReplaceAllFunc(scrubbed, func(line []byte) []byte {
		m := kubeDropRE.FindSubmatch(line)
		if string(m[1]) != "certificate-authority" && string(m[2]) == "-data" {
			v := string(store.PEMValue(strings.Trim(strings.TrimSpace(string(m[3])), `"'`)))
			if v != "" && slices.ContainsFunc(placed, func(sd store.Standin) bool { return v == sd.CertPEM || v == sd.KeyPEM }) {
				return line
			}
		}
		dropped++
		return nil
	})
	return copy, cas, dropped
}
