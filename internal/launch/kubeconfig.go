package launch

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	kubeCARE = regexp.MustCompile(`(?m)^[ \t]*certificate-authority-data:[ \t]*["']?([A-Za-z0-9+/=]+)`)
	// Fields the sandbox's copy of a kubeconfig goes without, whole lines:
	//   - the cluster's CA: the gateway presents the proxy's certificate,
	//     which the sandbox's system roots trust; the proxy checks the real
	//     server against the real CA (upstream trust);
	//   - client certificates and keys: mutual TLS isn't brokered, and a
	//     marker in a *-data field isn't base64, which would make kubectl
	//     reject the whole file.
	kubeDropRE = regexp.MustCompile(`(?m)^[ \t]*(?:certificate-authority|client-certificate|client-key)(?:-data)?:.*(?:\n|$)`)
)

// isKubeconfig reports whether b looks like a kubeconfig.
func isKubeconfig(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "clusters:") && strings.Contains(s, "server:")
}

// kubeSandboxCopy returns the sandbox's copy of a kubeconfig (scrubbed is
// the redacted file) and the clusters' CAs from the real one (PEM).
func kubeSandboxCopy(scrubbed, real []byte) (copy []byte, cas []string, dropped int) {
	for _, m := range kubeCARE.FindAllSubmatch(real, -1) {
		if pem, err := base64.StdEncoding.DecodeString(string(m[1])); err == nil && strings.Contains(string(pem), "BEGIN CERTIFICATE") {
			cas = append(cas, string(pem))
		}
	}
	dropped = len(kubeDropRE.FindAll(scrubbed, -1))
	return kubeDropRE.ReplaceAll(scrubbed, nil), cas, dropped
}
