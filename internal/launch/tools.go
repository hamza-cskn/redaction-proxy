package launch

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/netutil"
	"redactproxy/internal/tools"
)

// What a project needs (package tools) comes into images between the sandbox's
// base and its own image: one for each tool, each on the one before it. An
// image's name is made of what is in it and below it. So projects that need the
// same share it, a start that needs nothing new makes nothing, and a changed
// version makes anew what stands on it and no more.
const (
	toolsRepo = "redactproxy-tools"
	// toolsLabel, with an image's sum behind it, is a label of that image and
	// of all that stand on it.
	toolsLabel = "redactproxy.tools."
	// mostTools is how much one project can have downloaded, in MB: the agent
	// can write the files that ask for it. The largest real ones need half.
	mostTools = 2000
	// toolTime is how long one way to bring a tool may take, and lostFor how
	// long one that went wrong isn't tried again.
	toolTime = 30 * time.Minute
	lostFor  = 24 * time.Hour
)

var toolsTagRE = regexp.MustCompile(`^` + toolsRepo + `:([0-9a-f]{12})$`)

// Lost is a way to bring a tool that went wrong, and why.
type Lost struct {
	Why   string    `json:"why"`
	Again bool      `json:"again,omitempty"` // it may work the next time
	At    time.Time `json:"at"`
}

// toolbox is the work on the tools of one project.
type toolbox struct {
	Deps
	stateDir string
	base, id string          // the image that they stand on
	needs    []tools.Need    // that the user's own lines don't bring
	have     map[string]bool // the images that are there
	lost     map[string]Lost // ways that went wrong, by the image that each would have made
	p        *progress
	log      string // the file with what one of them said that went wrong now
}

// layer is an image with one tool more than the one it stands on.
type layer struct {
	tools.Try
	need      int
	tag, from string
	instead   *Lost // why the first way doesn't work
}

// lack is a tool that the sandbox is without.
type lack struct {
	name string
	Lost
}

// tools brings what the project needs, and returns the image that the sandbox
// goes on from: the base itself if that has it all. A start doesn't fail for a
// tool: the sandbox is without one that can't be brought, and a line says so.
// The error is that the user stopped it. extra are the user's own lines, which
// come on top.
func (cfg *Config) tools(ctx context.Context, d Deps, s *Saved, extra string) (string, error) {
	b := &toolbox{Deps: d, stateDir: cfg.StateDir, base: cfg.SandboxBase, lost: s.lately(time.Now())}
	// A base of the user's own can be another Linux, and has its own tools.
	if !cfg.NoTools && madeImages[cfg.SandboxBase] != nil {
		needs, err := tools.Find(cfg.Workspace)
		b.needs = slices.DeleteFunc(needs, func(n tools.Need) bool { return n.In(extra) })
		if err == nil && len(b.needs) > 0 {
			err = b.look(ctx)
		}
		if err != nil {
			b.needs = nil
			fmt.Fprintf(d.Log, "The sandbox has its usual tools only: what more this project needs can't be found out: %s\n", clean(err.Error()))
		}
	}
	if err := b.make(ctx); err != nil {
		return "", err
	}
	layers, missing, lost := b.layers()
	image := cfg.SandboxBase
	s.Tools, s.Lost = nil, lost
	for _, l := range layers {
		image = l.tag
		s.Tools = append(s.Tools, l.tag)
	}
	fmt.Fprint(d.Log, without(missing, b.log))
	return image, nil
}

// look asks Docker for the base and for the images that are there.
func (b *toolbox) look(ctx context.Context) error {
	out, err := b.Run(ctx, nil, nil, "docker", "image", "inspect", "--format", "{{.Id}}", b.base)
	if err != nil {
		return errors.New(lastLine(string(out), err))
	}
	b.id = strings.TrimSpace(string(out))
	if out, err = b.Run(ctx, nil, nil, "docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", toolsRepo); err != nil {
		return errors.New(lastLine(string(out), err))
	}
	b.have = map[string]bool{}
	for _, tag := range strings.Fields(string(out)) {
		b.have[tag] = true
	}
	return nil
}

// layers are the images for the needs, by the first way of each that didn't
// go wrong, and the needs that have none. lost is what to remember of the
// ways that did: one that may work the next time only where another one does
// until then.
func (b *toolbox) layers() (ls []layer, missing []lack, lost map[string]Lost) {
	lost = map[string]Lost{}
	from, sum, mb := b.base, b.id, 0
	for i, n := range b.needs {
		var why []Lost
		went := map[string]Lost{}
		found := false
		for _, try := range n.Tries {
			// Another version is no help where the way to it is shut for now.
			if len(why) > 0 && why[len(why)-1].Again && try.Name != n.Tries[0].Name {
				break
			}
			if len(try.Lines) == 0 {
				why = append(why, Lost{Why: "redactproxy knows no way to bring it"})
				continue
			}
			if mb+n.MB > mostTools {
				why = append(why, Lost{Why: fmt.Sprintf("a project gets %d GB of tools at most", mostTools/1000)})
				break
			}
			next := toolsSum(sum, try.Lines)
			l := layer{Try: try, need: i, tag: toolsRepo + ":" + next, from: from}
			if bad, ok := b.lost[l.tag]; ok {
				why, went[l.tag] = append(why, bad), bad
				continue
			}
			if len(why) > 0 {
				l.instead = &why[0]
			}
			ls = append(ls, l)
			from, sum, mb, found = l.tag, next, mb+n.MB, true
			break
		}
		if !found {
			missing = append(missing, lack{n.Tries[0].Name, why[len(why)-1]})
		}
		for tag, l := range went {
			if found || !l.Again {
				lost[tag] = l
			}
		}
	}
	return ls, missing, lost
}

// toolsSum is what names an image: the one below it, and its lines.
func toolsSum(below string, lines []string) string {
	h := sha256.Sum256([]byte(below + "\n" + strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:])[:12]
}

// due are the images to make: those above the last one that is there.
func (b *toolbox) due() []layer {
	ls, _, _ := b.layers()
	at := len(ls)
	for at > 0 && !b.have[ls[at-1].tag] {
		at--
	}
	return ls[at:]
}

// make makes the images that are due, and says how far it is. The error is
// that the user stopped it.
func (b *toolbox) make(ctx context.Context) error {
	due := b.due()
	if len(due) == 0 {
		return nil
	}
	fmt.Fprintln(b.Log, b.needed(due))
	b.p = newProgress(b.Log, "", time.Now)
	b.p.total = len(due)
	defer b.p.ticking()()
	info, _ := b.docker(ctx)
	disk := b.disk(info)
	for len(due) > 0 {
		l, named := due[0], b.needs[due[0].need].Tries[0].Name
		b.p.begin(l.Name)
		left, lost := b.bring(ctx, l, disk)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if lost != nil {
			b.lost[l.tag] = *lost
		} else {
			b.have[l.tag] = true
			if left != nil {
				b.p.end(", without " + all(left))
			} else {
				b.p.end("")
			}
			if l.Name != named {
				fmt.Fprintf(b.Log, "The sandbox has %s in place of %s: %s.\n", l.Name, named, l.instead.Why)
			}
		}
		due = b.due()
		if lost != nil && (len(due) == 0 || due[0].need != l.need) { // it has no other way
			b.p.fail(named, "not brought")
		}
	}
	return nil
}

// bring makes one image, or says why not. left is what it hasn't of all that it
// was to have.
func (b *toolbox) bring(ctx context.Context, l layer, disk string) (left []string, _ *Lost) {
	// Unpacked it is three times what is downloaded, about, and Docker keeps
	// the download for a while.
	if free, ok := b.free(disk); ok && free < int64(b.needs[l.need].MB)<<22+2<<30 {
		return nil, &Lost{Why: fmt.Sprintf("only %.1f GB are free on the disk", float64(free)/(1<<30)), Again: true, At: time.Now()}
	}
	within, cancel := context.WithTimeout(ctx, toolTime)
	defer cancel()
	_, sum, _ := strings.Cut(l.tag, ":")
	files := map[string][]byte{"Dockerfile": []byte(toolsDockerfile(l.from, l.Lines)), networkCA: nil}
	out, err := b.build(within, b.stateDir, files, "Dockerfile", l.tag, toolsLabel+sum+"="+l.Name, b.p)
	if err == nil {
		return l.Left(out), nil
	}
	lost := b.whyLost(out)
	if within.Err() != nil {
		lost = Lost{Why: fmt.Sprintf("it took more than %d minutes", int(toolTime.Minutes())), Again: true}
	}
	lost.At = time.Now()
	var t Trouble
	b.keep(b.stateDir, "bringing "+l.Name, err, out, "", &t)
	b.log = t.Log
	return nil, &lost
}

// loads goes in front of the commands of a tool's lines: a network that opens
// connections has its own CA, and each program that loads something looks for
// it in another place. Nothing of it stays in the image.
const loads = `--mount=type=bind,source=` + networkCA + `,target=/tmp/` + networkCA + ` --mount=type=tmpfs,target=/run/loads \
    if [ -s /tmp/` + networkCA + ` ]; then \
      ca=/run/loads/ca.pem && cat ` + bundle + ` /tmp/` + networkCA + ` > $ca \
      && export SSL_CERT_FILE=$ca CURL_CA_BUNDLE=$ca PIP_CERT=$ca HEX_CACERTS_PATH=$ca NODE_EXTRA_CA_CERTS=$ca; \
    fi; \
    `

// toolsDockerfile is an image with these lines on another one. They are lines
// as a user writes them for -sandbox-dockerfile.
func toolsDockerfile(from string, lines []string) string {
	var s strings.Builder
	fmt.Fprintf(&s, "FROM %s\nUSER root\n", from)
	for _, line := range lines {
		if command, ok := strings.CutPrefix(line, "RUN "); ok {
			line = "RUN " + loads + command
		}
		s.WriteString(line + "\n")
	}
	return s.String()
}

var (
	noImageRE   = regexp.MustCompile(`(?m)failed to resolve source metadata for \S+ .*not found\s*$`)
	noPackageRE = regexp.MustCompile(`Unable to locate package|has no installation candidate|No matching version found|No matching distribution found`)
	hubLimitRE  = regexp.MustCompile(`toomanyrequests|pull rate limit`)
)

// whyLost says why a tool couldn't be brought, from what the build printed,
// and whether the next start may do better. Nothing of the text is in it: a
// program can print the address of a proxy, with its password.
func (b *toolbox) whyLost(out string) Lost {
	switch {
	case hubLimitRE.MatchString(out):
		return Lost{Why: "Docker Hub gives no more images for now to someone without an account: wait an hour, or docker login", Again: true}
	case noImageRE.MatchString(out):
		return Lost{Why: "there is no image of it"}
	case noPackageRE.MatchString(out):
		return Lost{Why: "there is no package of it"}
	}
	if t := b.machine().explain(out); t != nil {
		return Lost{Why: t.Cause, Again: true}
	}
	// The end only: a program that is compiled has words like "timeout" too.
	lines := strings.Split(out, "\n")
	if host, why := netutil.Unreached(strings.Join(lines[max(0, len(lines)-40):], "\n")); why != "" {
		return Lost{Why: cmp.Or(host, "a server") + " can't be reached: " + why, Again: true}
	}
	return Lost{Why: "its installation failed"}
}

// needed is what a person is told before.
func (b *toolbox) needed(due []layer) string {
	var names []string
	mb := 0
	for _, l := range due {
		if !slices.Contains(names, l.Name) {
			names = append(names, l.Name)
		}
		mb += b.needs[l.need].MB
	}
	long := "about a minute"
	if mb > 600 {
		long = fmt.Sprintf("some minutes and %.1f GB; -no-tools starts without them", float64(mb)/1000)
	} else if mb > 200 {
		long = "some minutes"
	}
	return fmt.Sprintf("This project needs %s: the sandbox gets %s, once, %s.", all(names), them(names), long)
}

func them(names []string) string {
	if len(names) == 1 && !strings.HasPrefix(names[0], "some ") {
		return "it"
	}
	return "them"
}

// all are names as one says them: a, b and c.
func all(names []string) string {
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// without says what the sandbox is without, and what to do about it. log is
// the file with what went wrong now.
func without(missing []lack, log string) string {
	var later, never []string
	for _, m := range missing {
		to := &never
		if m.Again {
			to = &later
		}
		if s := m.name + " (" + m.Why + ")"; !slices.Contains(*to, s) {
			*to = append(*to, s)
		}
	}
	said := ""
	if never != nil {
		said += "Missing in the sandbox: " + strings.Join(never, "; ") + ". Dockerfile lines of your own can bring it: -sandbox-dockerfile FILE (docs/opencode.md).\n"
	}
	if later != nil {
		said += "Missing in the sandbox: " + strings.Join(later, "; ") + ". The next start tries it again.\n"
	}
	if said != "" && log != "" {
		said += "  everything it said: " + log + "\n"
	}
	return said
}

// dropTools removes the images with tools that a project had and doesn't use
// any more, unless something else stands on them.
func (d Deps) dropTools(ctx context.Context, had, uses []string) {
	for _, tag := range slices.Backward(had) {
		m := toolsTagRE.FindStringSubmatch(tag)
		if m == nil || slices.Contains(uses, tag) {
			continue
		}
		on := func(more ...string) []string {
			out, err := d.Run(ctx, nil, nil, "docker", append([]string{"image", "ls", "--filter", "label=" + toolsLabel + m[1]}, more...)...)
			if err != nil {
				return nil
			}
			return strings.Fields(string(out))
		}
		// A sandbox's image that was made anew leaves the old one without a
		// name. Docker refuses to remove one that a container is made of.
		for _, id := range on("--filter", "dangling=true", "--format", "{{.ID}}") {
			d.Run(ctx, nil, nil, "docker", "image", "rm", id)
		}
		if all := on("--format", "{{.Repository}}:{{.Tag}}"); slices.Equal(all, []string{tag}) {
			d.Run(ctx, nil, nil, "docker", "image", "rm", tag)
		}
	}
}

// toolsCheck is what doctor says of the project's tools.
func (cfg Config) toolsCheck() Check {
	c := Check{Name: "tools"}
	if cfg.NoTools || madeImages[cfg.SandboxBase] == nil {
		c.Note = "only what the sandbox's image has (-no-tools=false brings what the project needs)"
		if !cfg.NoTools {
			c.Note = "what your own image has (-sandbox-base)"
		}
		return c
	}
	extra, _ := sandboxExtra(cfg.SandboxDockerfile) // what is wrong with it is the launch's to say
	needs, _ := tools.Find(cfg.Workspace)
	var gets, not []string
	for _, n := range needs {
		if name := n.Tries[0].Name; n.In(extra) || slices.Contains(gets, name) {
			continue
		} else if len(n.Tries[0].Lines) == 0 {
			not = append(not, name)
		} else {
			gets = append(gets, name)
		}
	}
	switch {
	case not != nil:
		c.Problem, c.Warning = "the sandbox has no "+strings.Join(not, " and no "), true
		c.Fix = "Dockerfile lines of your own can bring it: -sandbox-dockerfile FILE (docs/opencode.md)"
	case gets != nil:
		c.Note = "this project needs " + all(gets) + ", and the sandbox gets " + them(gets) + " by itself"
	default:
		c.Note = "this project needs none that the sandbox doesn't have"
	}
	return c
}
