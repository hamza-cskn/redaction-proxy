package launch

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
)

// knownHostsFile is where the sandbox's ssh finds the hosts' keys: the
// client's default global file, so no ssh configuration is needed.
const knownHostsFile = "/etc/ssh/ssh_known_hosts"

// knownHostsCopy is the sandbox's copy of a known_hosts file. Every line
// must parse, so a private key given by mistake is refused, not copied.
// Host keys go as they are (a scrub would turn them into markers and the
// check would fail); host names and addresses are scrubbed like a
// credential file's, and hashed ones (|1|…) name no host and stay. Comments
// are left out.
func knownHostsCopy(b []byte, eng *detect.Engine) ([]byte, error) {
	var out bytes.Buffer
	for i, line := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		mark, hosts, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil || len(hosts) == 0 {
			return nil, fmt.Errorf("launch: known_hosts line %d: not a host key line", i+1)
		}
		for j, h := range hosts {
			if strings.HasPrefix(h, "|") {
				continue
			}
			s, err := scrub.File(knownHostsFile, []byte(h), eng)
			if err != nil {
				return nil, err
			}
			hosts[j] = string(s)
		}
		if mark != "" {
			out.WriteString("@" + mark + " ")
		}
		fmt.Fprintf(&out, "%s %s %s\n", strings.Join(hosts, ","), key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()))
	}
	if out.Len() == 0 {
		return nil, errors.New("launch: the known_hosts file has no host key")
	}
	return out.Bytes(), nil
}
