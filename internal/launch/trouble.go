package launch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"redactproxy/internal/netutil"
	"redactproxy/internal/statedir"
)

// Trouble is why something a person asked for didn't happen: one cause, and
// one thing to do about it. Log is the file with all that Docker and the
// proxy said, if there is more to read.
type Trouble struct{ Cause, Fix, Log string }

func (t *Trouble) Error() string {
	s := t.Cause
	if t.Fix != "" {
		s += "\n  fix: " + t.Fix
	}
	if t.Log != "" {
		s += "\n  everything it said: " + t.Log
	}
	return s
}

// ErrStopped: the user stopped a launch before the sandbox was up.
var ErrStopped = errors.New("stopped; nothing is left running")

const (
	notRunning     = "Docker is not running"
	cantNetwork    = "Docker can't make the sandbox's network here (macvlan on a dummy interface)"
	cantNetworkFix = "sudo modprobe -a macvlan dummy; where there are no such modules, on Ubuntu: sudo apt-get install linux-modules-extra-$(uname -r)"
)

// troubles are what Docker says when it can't do its part, and what that
// means. The first that matches counts; $1 is the expression's group.
func (m Machine) troubles() []known {
	return []known{
		{`(?i)permission denied while trying to connect to the docker`, "your user may not use Docker", notAllowedFix},
		{`(?i)could not be found in this WSL \d distro|activate the WSL integration`, "Docker Desktop is not running, or not switched on for this Linux (" + m.WSL + ")", m.integration()},
		{`(?i)cannot connect to the docker daemon|failed to connect to the docker API|error during connect`, notRunning, m.startDocker()},
		{`(?m)^(?:.*network.*: )?Error response from daemon: operation not (?:supported|permitted)\s*$`, cantNetwork, cantNetworkFix},
		{`(?s)(?:Bind for|bind host port|listen tcp4?|exposing port TCP) 127\.0\.0\.1:(\d+).*(?:allocated|in use)`, "port $1 was taken by another program in the meantime", "start it again: it takes the next free port"},
		{unseenRE.String(), "Docker Desktop doesn't see this project's folder, as happens when the folder around it was deleted and made again", m.restartDocker()},
		{`(?i)Mounts denied|is not shared from the host|bind source path does not exist`, "Docker may not read this project's folder", m.shareFolder()},
		{`(?i)no space left on device`, "the disk is full", "free some space (docker system df shows what Docker's images take, docker image prune removes those that nothing uses), then start it again"},
		{`(?i)all predefined address pools|non-overlapping IPv4 address pool`, "Docker has no addresses left for another network", "docker network prune, which removes the networks that nothing uses"},
		{`(?i)No such image: (\S+)|pull access denied for ([^\s,]+)`, "Docker's image $1$2 is gone", "start it again: it is built again"},
	}
}

type known struct{ said, cause, fix string }

// explain is the trouble that a failed docker command's output tells of;
// nil: nothing that is known.
func (m Machine) explain(out string) *Trouble {
	for _, k := range m.troubles() {
		re := regexp.MustCompile(k.said)
		if at := re.FindStringSubmatchIndex(out); at != nil {
			return &Trouble{Cause: string(re.ExpandString(nil, k.cause, clean1(out), at)), Fix: k.fix}
		}
	}
	return nil
}

// clean1 is s with no control characters, byte for byte as long as s.
func clean1(s string) string {
	return strings.Map(func(c rune) rune {
		if c < ' ' || c == 0x7f {
			return ' '
		}
		return c
	}, s)
}

// commandError is a docker command that failed, for failed to explain.
type commandError struct {
	step, out string
	err       error
}

func (e *commandError) Error() string {
	return fmt.Sprintf("%s: %v: %s", e.step, e.err, clean(lastLine(e.out, e.err)))
}

// failed is a step of the launch that Docker didn't get done: out is what
// the command printed, proxyLog the proxy's log, if there is one. Both are
// kept in the state directory.
func (d Deps) failed(stateDir, step string, err error, out, proxyLog string) error {
	const again = "start it once more; if it stops again, the log below has the whole story"
	t := d.machine().explain(out)
	if errors.Is(err, errStuck) {
		t = &Trouble{Cause: "the sandbox was stopped before it was ready: " + err.Error(), Fix: again}
	}
	if t == nil {
		t = notReached("a part of the sandbox", out)
	}
	why := proxyError(proxyLog)
	if why == "" && strings.TrimSpace(proxyLog) != "" {
		why = clean(ofProxy(lastLine(proxyLog, nil)))
	}
	if t == nil && why != "" {
		t = &Trouble{Cause: "the proxy stopped: " + why, Fix: again}
	}
	if t == nil {
		t = &Trouble{Cause: fmt.Sprintf("%s failed: %s", step, clean(lastLine(out, err))), Fix: again}
	}
	d.keep(stateDir, step, err, out, proxyLog, t)
	return t
}

// dockerFailed is failed for err if that is a docker command's, else err.
func (d Deps) dockerFailed(stateDir string, err error) error {
	var c *commandError
	if errors.As(err, &c) {
		return d.failed(stateDir, c.step, c.err, c.out, "")
	}
	return err
}

// keep writes what Docker and the proxy said into the state directory, and
// where that is into t.
func (d Deps) keep(stateDir, step string, err error, out, proxyLog string, t *Trouble) {
	log := filepath.Join(stateDir, logFile)
	if statedir.Write(log, []byte(fmt.Sprintf("%s: %v\n\n%s\n\nthe proxy's log:\n%s\n", step, err, out, proxyLog)), 0o600) == nil {
		t.Log = log
	}
}

// otherKey says what to do when the state was encrypted with another store
// key than the launcher has now, or is damaged.
func otherKey(err error) error {
	why := ""
	for said, is := range map[string]string{
		"decryption failed":  "was locked with another key than the one there is now, or is damaged",
		"not a store file":   "can't be read any more",
		"not a CA file":      "can't be read any more",
		"corrupted contents": "can't be read any more",
	} {
		if strings.Contains(err.Error(), said) {
			why = is
		}
	}
	if why == "" {
		return err
	}
	return &Trouble{Cause: "what this project's sandbox has kept " + why,
		Fix: "redactproxy reset, which starts it over: your project stays, the agent's sessions and your approvals go"}
}

// Full is err, or what to do when it says that the disk is full.
func Full(err error) error {
	if !errors.Is(err, syscall.ENOSPC) && !errors.Is(err, syscall.EDQUOT) {
		return err
	}
	cause := "the disk is full"
	var at *fs.PathError
	if errors.As(err, &at) {
		cause += ": nothing more can be written to " + clean(filepath.Dir(at.Path))
	}
	return &Trouble{Cause: cause, Fix: "free some space, then type the same again"}
}

// logFile keeps what Docker and the proxy said when a launch failed.
const logFile = "launch.log"

// proxyError is the last error in the proxy's log, as Compose prints it.
func proxyError(log string) string {
	lines := strings.Split(log, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var e struct{ Level, Err string }
		if json.Unmarshal([]byte(ofProxy(lines[i])), &e) == nil && e.Level == "ERROR" && e.Err != "" {
			return clean(e.Err)
		}
	}
	return ""
}

// ofProxy is a line of the log without the container's name in front of it.
func ofProxy(line string) string {
	if _, rest, ok := strings.Cut(line, "| "); ok {
		return rest
	}
	return line
}

// lastLine is the line of a command's output that says what went wrong, as
// far as one can tell: the last one that isn't empty.
func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if s := strings.TrimSpace(lines[len(lines)-1]); s != "" {
		return s
	}
	return err.Error()
}

// notReached is the trouble of a download that failed: the host and why, if
// the output tells.
func notReached(what, out string) *Trouble {
	host, why := netutil.Unreached(out)
	if why == "" {
		return nil
	}
	t := &Trouble{Cause: what + " can't be downloaded: " + why,
		Fix: "check this computer's connection, then start it again: it goes on where it stopped"}
	if host != "" {
		t.Cause = fmt.Sprintf("%s can't be downloaded from %s: %s", what, host, why)
	}
	return t
}
