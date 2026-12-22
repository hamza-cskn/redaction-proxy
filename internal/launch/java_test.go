package launch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The CA goes into the store Java reads, for every JDK an image brings.
// JDK 8 (elunez/eladmin asks for it) has its store in the jre directory and
// doesn't know -cacerts: the image was never built. The keytools here
// answer as the real ones do (8u402 and 21).
func TestJavaTrustsTheCA(t *testing.T) {
	d := SandboxDockerfile("base:1", "proxy:1", 1000, 1000, nil, "")
	var line string
	for _, l := range strings.Split(strings.ReplaceAll(d, "\\\n", ""), "\n") {
		if strings.HasPrefix(l, "RUN ") && strings.Contains(l, "keytool") {
			line = strings.TrimPrefix(l, "RUN ")
		}
	}
	for name, c := range map[string]struct{ home, keytool string }{
		"JDK 8":                  {"/opt/java 8/jre", `case " $* " in *" -cacerts "*) echo "Illegal option:  -cacerts"; exit 1;; esac`},
		"JDK 21":                 {"/opt/java/openjdk", `case " $* " in *" -cacerts "*) set -- "$@" -keystore "$HOME_OF_JAVA/lib/security/cacerts";; esac`},
		"a JVM that doesn't say": {"", ""},
		"no Java":                {"", "none"},
	} {
		dir := t.TempDir()
		log := filepath.Join(dir, "log")
		if c.keytool != "none" {
			script := "#!/bin/sh\n" + c.keytool + `
case "$*" in
*-XshowSettings:properties*) echo "Picked up JAVA_TOOL_OPTIONS: -Djava.home = x" >&2
	printf 'Property settings:\n    java.class.path = \n' >&2
	[ -z "$HOME_OF_JAVA" ] || echo "    java.home = $HOME_OF_JAVA" >&2
	echo "Key and Certificate Management Tool" >&2;;
*) for a; do echo "$a"; done > "$LOG";;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "keytool"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("/bin/sh", "-c", line)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "HOME_OF_JAVA=" + c.home, "LOG=" + log}
		if name == "no Java" {
			cmd.Env[0] = "PATH=" + dir
		}
		out, err := cmd.CombinedOutput()
		args, _ := os.ReadFile(log)
		switch {
		case name == "no Java":
			if err != nil {
				t.Errorf("%s: %v: %s", name, err, out)
			}
		case c.home == "":
			if err == nil || len(args) > 0 {
				t.Errorf("%s: a store was made up: %q", name, args)
			}
		case err != nil || !strings.Contains(string(args), "-importcert\n") || !strings.Contains(string(args), "-keystore\n"+c.home+"/lib/security/cacerts\n") ||
			!strings.Contains(string(args), "-file\n"+caFile+"\n"):
			t.Errorf("%s: %v: %s\nkeytool got %q", name, err, out, args)
		}
	}
}
