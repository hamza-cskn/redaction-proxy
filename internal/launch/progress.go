package launch

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
)

// progress tells a person how far a docker build is, from what BuildKit
// prints with --progress=plain: a line for each part that is done, and one
// now and then on what takes long. The steps that copy a file inside the
// build are no news.
type progress struct {
	out   io.Writer
	total int // the parts of the whole build
	now   func() time.Time

	mu    sync.Mutex
	done  int
	parts map[string]*part // by BuildKit's number
	order []string
	said  time.Time
	whole *part // what the build that runs is all of (begin)
}

type part struct {
	name  string
	begun time.Time
	note  string // how much of it, as far as the program that loads it says
	ended bool
}

// newProgress is the progress of a build of this Dockerfile.
func newProgress(out io.Writer, dockerfile string, now func() time.Time) *progress {
	p := &progress{out: out, now: now, said: now(), parts: map[string]*part{}}
	seen, stages := map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(dockerfile, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) > 1 && f[0] == "FROM":
			if !seen[f[1]] && !stages[f[1]] {
				p.total++
			}
			seen[f[1]] = true
			if len(f) == 4 && strings.EqualFold(f[2], "AS") {
				stages[f[3]] = true
			}
		case len(f) > 0 && f[0] == "RUN":
			p.total++
		}
	}
	return p
}

var (
	stepRE = regexp.MustCompile(`^(#\d+) (?:\[[^\]]*\d+/\d+\] (RUN|FROM) (.*)|(DONE|CACHED)\b.*|(.*))$`)
	// How far a layer or apt is.
	loadedRE = regexp.MustCompile(`^sha256:\S+ ([\d.]+[kMG]?B) / ([\d.]+[kMG]?B)`)
	aptRE    = regexp.MustCompile(`Need to get ([\d.]+ [kMG]?B)`)
	stepURL  = regexp.MustCompile(`https?://([A-Za-z0-9.-]+)/`)
)

// partNames are what a step brings, by a word of its command.
var partNames = []struct{ in, name string }{
	{"/@opencode/", "OpenCode"},
	{"/@anthropic-ai/", "Claude Code"},
	{"nodejs.org/", "Node.js"},
	{"dl.k8s.io/", "kubectl"},
	{"get.helm.sh/", "helm"},
	{"github.com/cli/cli/", "GitHub's gh"},
	{"awscli.amazonaws.com/", "the AWS tools"},
	{"uv.whl", "Python's uv"},
	{"corepack enable", "pnpm and yarn"},
	{"build-essential", "git, Python and the compilers"},
	{"apt-get install", "what the downloads need"},
	{"apk add", "the proxy's own tools"},
	{"npm ci", "Claude Code's adapter"},
	{"--version", "a first start of each tool"},
}

// partName names a step of a build in plain words.
func partName(verb, command string) string {
	if verb == "FROM" {
		image, _, _ := strings.Cut(command, "@")
		return "the base system (" + clean(strings.TrimPrefix(image, "docker.io/library/")) + ")"
	}
	for _, n := range partNames {
		if strings.Contains(command, n.in) {
			return n.name
		}
	}
	if m := stepURL.FindStringSubmatch(command); m != nil {
		return "a tool from " + m[1]
	}
	return "some settings"
}

// begin begins a part that is a build of its own: its steps are no news. One
// that hasn't ended goes on under another name.
func (p *progress) begin(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.whole != nil && !p.whole.ended {
		p.whole.name, p.whole.note = name, ""
		return
	}
	p.whole = &part{name: name, begun: p.now()}
	p.parts, p.order = map[string]*part{name: p.whole}, []string{name}
}

// end ends it, and says how long it took, with a note behind.
func (p *progress) end(note string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.over(p.whole, since(p.now().Sub(p.whole.begun))+note)
}

// fail ends it where it came to nothing.
func (p *progress) fail(name, how string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.whole.name = name
	p.over(p.whole, how)
}

// over says that a part is done.
func (p *progress) over(t *part, how string) {
	t.ended = true
	p.done++
	p.total = max(p.total, p.done)
	p.said = p.now()
	fmt.Fprintf(p.out, "  %2d of %d  %s: %s\n", p.done, p.total, t.name, how)
}

// line takes one line of BuildKit's output.
func (p *progress) line(s string) {
	m := stepRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.whole != nil {
		p.whole.hear(m[5])
		return
	}
	t := p.parts[m[1]]
	switch {
	case m[2] != "" && t == nil:
		p.parts[m[1]] = &part{name: partName(m[2], m[3]), begun: p.now()}
		p.order = append(p.order, m[1])
	case t == nil || t.ended:
	case m[4] == "DONE":
		p.over(t, since(p.now().Sub(t.begun)))
	case m[4] != "":
		p.over(t, "was there already")
	default:
		t.hear(m[5])
	}
}

// hear takes how far a part is, if that is what a program in it says.
func (t *part) hear(s string) {
	if n := loadedRE.FindStringSubmatch(s); n != nil {
		t.note = n[1] + " of " + n[2]
	} else if n := aptRE.FindStringSubmatch(s); n != nil {
		t.note = n[1]
	}
}

// quiet is how long nothing is said of a build that goes on.
const quiet = 20 * time.Second

// ticking lets it tick until the function that it returns is called.
func (p *progress) ticking() (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				p.tick()
			}
		}
	}()
	return func() { close(done) }
}

// tick says what the build is at, if nothing was said for a while.
func (p *progress) tick() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.now().Sub(p.said) < quiet {
		return
	}
	var at []string
	for _, id := range p.order {
		if t := p.parts[id]; !t.ended {
			s := t.name + ", " + since(p.now().Sub(t.begun))
			if t.note != "" {
				s += ", " + t.note
			}
			at = append(at, s)
		}
	}
	if len(at) == 0 {
		at = []string{"putting it together"}
	}
	p.said = p.now()
	fmt.Fprintf(p.out, "           still at it: %s\n", strings.Join(at, "; "))
}

// since is a duration as one says it.
func since(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
}

// failedPart is the part whose step failed, from BuildKit's output; "" if
// it names none.
func failedPart(out string) string {
	names, last := map[string]string{}, ""
	for _, line := range strings.Split(out, "\n") {
		m := stepRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		if m[2] != "" {
			names[m[1]] = partName(m[2], m[3])
		}
		if strings.HasPrefix(m[5], "ERROR") && names[m[1]] != "" {
			last = names[m[1]]
		}
	}
	return last
}
