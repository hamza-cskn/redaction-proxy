package launch

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var probeB64 = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)

// leak: any 20-char window of a real key's PEM body, or 12 raw bytes of its DER, in any decoding of text.
func probeLeak(text string, keys []string) string {
	views := []string{text, strings.NewReplacer(`\n`, "\n", `\r`, "", "\r", "").Replace(text)}
	// joined view: strip all whitespace & escapes so folded base64 is one run
	views = append(views, regexp.MustCompile(`(\\n|\\r|\s)+`).ReplaceAllString(text, ""))
	for i := 0; i < len(views) && len(views) < 2000; i++ {
		for _, run := range probeB64.FindAllString(views[i], -1) {
			for off := 0; off < 4; off++ {
				r := run[off:]
				r = strings.TrimRight(r, "=")
				r = r[:len(r)/4*4]
				if b, err := base64.StdEncoding.DecodeString(r); err == nil && len(b) > 8 {
					views = append(views, string(b))
				}
			}
		}
		for rest := []byte(views[i]); ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			views = append(views, string(b.Bytes))
		}
	}
	all := strings.Join(views, "\n")
	for _, k := range keys {
		var der []byte
		for rest := []byte(k); ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			if strings.Contains(b.Type, "KEY") {
				der = b.Bytes
			}
		}
		body := base64.StdEncoding.EncodeToString(der)
		for i := 64; i+20 <= len(body); i += 7 {
			if strings.Contains(all, body[i:i+20]) {
				return "base64 window of real key"
			}
		}
		for i := 48; i+12 <= len(der); i += 5 {
			if strings.Contains(all, string(der[i:i+12])) {
				return "raw DER window of real key"
			}
		}
	}
	return ""
}

func TestProbeRun(t *testing.T) {
	dir := os.Getenv("PROBE_DIR")
	which := os.Getenv("PROBE_WHICH")
	ins, _ := filepath.Glob(dir + "/inputs/*.json")
	for _, in := range ins {
		var c struct {
			Name, Target, Text string
			Keys               []string
		}
		b, _ := os.ReadFile(in)
		json.Unmarshal(b, &c)
		state, d := t.TempDir(), t.TempDir()
		f := filepath.Join(d, filepath.Base(c.Target))
		os.WriteFile(f, []byte(c.Text), 0o600)
		cfg := Config{StateDir: state, Mounts: map[string]string{c.Target: f}}
		for round := 1; round <= 2; round++ {
			out, mapped, err := probeScrub(t, cfg, c.Target)
			if err != nil {
				t.Errorf("%s: %v", c.Name, err)
				continue
			}
			if l := probeLeak(string(out), c.Keys); l != "" {
				t.Errorf("LEAK %s round %d: %s", c.Name, round, l)
			}
			sfx := ""
			if round == 2 {
				sfx = ".2"
			}
			os.WriteFile(filepath.Join(dir, "out", which, c.Name+sfx+".raw"), out, 0o600)
			os.WriteFile(filepath.Join(dir, "out", which, c.Name+sfx+".mapped"), mapped, 0o600)
		}
	}
	_ = io.Discard
}
