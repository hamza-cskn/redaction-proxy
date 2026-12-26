package launch

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/gateway"
)

// gather is how long the console waits for more blocked hosts after the first.
var gather = 5 * time.Second

// together is the console's output. The hosts that were blocked only because the
// allow list doesn't hold them (alarm.Event.Allow) are told in one line: a build
// that looks up a certificate asks for eight at once. The line names every one.
// Whether something fails without a host, the proxy can't know.
type together struct {
	mu    sync.Mutex
	out   io.Writer
	hosts []alarm.Event
}

func (t *together) Write(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.out.Write(b)
}

func (t *together) add(e alarm.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hosts = append(t.hosts, e); len(t.hosts) == 1 {
		time.AfterFunc(gather, t.tell)
	}
}

// tell prints the line of the hosts that came until now.
func (t *together) tell() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.hosts) > 0 {
		fmt.Fprintln(t.out, describeHosts(t.hosts))
		t.hosts = nil
	}
}

// describeHosts is Describe for blocked hosts: one is told as ever.
func describeHosts(es []alarm.Event) string {
	var names []string
	for _, e := range es {
		if n := clean(e.Allow); !slices.Contains(names, n) { // on port 80 and on 443
			names = append(names, n)
		}
	}
	if len(names) == 1 {
		return Describe(es[0])
	}
	return fmt.Sprintf("%s NOTICE [gateway] connections from the sandbox to %d hosts were blocked: they are not in the policy's allow list; destinations=%s; to allow one, type: allow HOST",
		es[0].Time.Local().Format("15:04:05"), len(names), gateway.Quiet(strings.Join(names, ", ")))
}
