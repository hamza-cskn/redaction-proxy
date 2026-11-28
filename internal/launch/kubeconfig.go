package launch

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/store"
)

var (
	kubeCARE = regexp.MustCompile(`(?m)^[ \t]*(certificate-authority-data):[ \t]*(.*)(?:\n|$)`)
	// A block scalar's header: the value is on the lines below.
	kubeBlockRE = regexp.MustCompile(`^[|>][+\-0-9]*$`)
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
// stays only when its value, on its line or folded over the lines below,
// is exactly the base64 of a placed stand-in's half; anything else, which
// detection may have missed, goes.
func kubeSandboxCopy(scrubbed, real []byte, placed []store.Standin) (copy []byte, cas []string, dropped int) {
	for _, m := range kubeCARE.FindAllSubmatchIndex(real, -1) {
		v := kubeFieldValue(real, string(real[m[4]:m[5]]), m[1], m[2]-m[0])
		if pem, err := base64.StdEncoding.DecodeString(v); err == nil && strings.Contains(string(pem), "BEGIN CERTIFICATE") {
			cas = append(cas, string(pem))
		}
	}
	last := 0
	for _, m := range kubeDropRE.FindAllSubmatchIndex(scrubbed, -1) {
		if m[0] < last {
			continue // a line already dropped as another's continuation
		}
		if string(scrubbed[m[2]:m[3]]) != "certificate-authority" && m[5] > m[4] {
			v := string(store.PEMValue(kubeFieldValue(scrubbed, string(scrubbed[m[6]:m[7]]), m[1], m[2]-m[0])))
			if v != "" && slices.ContainsFunc(placed, func(sd store.Standin) bool { return v == sd.CertPEM || v == sd.KeyPEM }) {
				continue
			}
		}
		copy = append(copy, scrubbed[last:m[0]]...)
		last = kubeValueEnd(scrubbed, m[1], m[2]-m[0])
		dropped++
	}
	copy = append(copy, scrubbed[last:]...)
	return copy, cas, dropped
}

// kubeFieldValue returns the value of a field whose own line holds first
// and ends at end, indented by indent, as one run: without quotes, and
// joined with the lines that continue it (kubeValueEnd), a block
// scalar's or a wrapped plain value's. Base64 has no white space of its
// own, so none is kept.
func kubeFieldValue(b []byte, first string, end, indent int) string {
	first = strings.Trim(strings.TrimSpace(first), `"'`)
	if kubeBlockRE.MatchString(first) {
		first = ""
	}
	return first + strings.Join(strings.Fields(string(b[end:kubeValueEnd(b, end, indent)])), "")
}

// kubeValueEnd returns where the value of a field ends whose own line ends
// at end and is indented by indent: after the lines right below that are
// indented deeper, which continue it (a block scalar's, a wrapped plain
// value's), and the blank lines between them.
func kubeValueEnd(b []byte, end, indent int) int {
	for i := end; i < len(b); {
		nl := bytes.IndexByte(b[i:], '\n')
		line := b[i:]
		if nl >= 0 {
			line = b[i : i+nl+1]
		}
		text := bytes.TrimLeft(line, " \t")
		switch {
		case len(bytes.TrimSpace(text)) == 0: // part of the value only if a deeper line follows
		case len(line)-len(text) > indent:
			end = i + len(line)
		default:
			return end
		}
		i += len(line)
	}
	return end
}
