package launch

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"redactproxy/internal/fsproj"
)

// Unwritten is what the sandbox wrote and the project doesn't have yet: the disk
// is full, or a directory read-only. The zero value: all is well.
type Unwritten struct {
	files map[string]string // by the name the sandbox knows, and why; "": it wasn't finished
	// unknown: nobody could write down which files these are, and there may be
	// more. The next start only sets aside what differs.
	unknown bool
}

// Unwritten asks the proxy, which tries once more. If it doesn't answer, there is
// only what it wrote down, and that is read once it has stopped (Left).
func (r *Running) Unwritten() Unwritten {
	ctx, cancel := context.WithTimeout(context.Background(), lastWord)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__redactproxy/unwritten", r.HostPort), nil)
	if err != nil {
		return Unwritten{}
	}
	req.Header.Set("Authorization", "Bearer "+r.ConsoleToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Unwritten{}
	}
	defer resp.Body.Close()
	var u fsproj.Unwritten
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&u) != nil {
		return Unwritten{}
	}
	return Unwritten{u.Files, !u.Kept}
}

// lastWord is how long a stop waits for a proxy that may not answer any more.
var lastWord = 5 * time.Second

// Left is what the sandbox that used the state directory last has left to the
// next start.
func Left(stateDir string) Unwritten {
	u := fsproj.LeftIn(stateDir)
	return Unwritten{u.Files, !u.Kept}
}

// Left is what the sandbox has left, once it is down. before is what the proxy
// said last: it counts if the proxy could not write it down.
func (r *Running) Left(before Unwritten) Unwritten {
	now := Left(r.stateDir)
	if now.unknown {
		for f, why := range before.files {
			if _, ok := now.files[f]; !ok {
				now.files[f] = why
			}
		}
	}
	return now
}

// outlived is for a sandbox that runs on without its proxy, which ended by itself: a
// crash, or no memory left. What it writes until it is down no pass takes over, and the
// list of the last one doesn't name it. Who stops both in order stops the proxy last.
func (d docker) outlived(ctx context.Context, stateDir string) {
	if proxy, err := d.compose(ctx, nil, "ps", "-q", "proxy"); err != nil || proxy != "" {
		return
	}
	if sandbox, err := d.compose(ctx, nil, "ps", "-q", "sandbox"); err == nil && sandbox != "" {
		fsproj.DoubtIn(stateDir)
	}
}

// Any reports whether there is anything, as far as one knows.
func (u Unwritten) Any() bool { return len(u.files) > 0 || u.unknown }

// Lost reports whether a stop now would lose something: the next start wouldn't
// write it.
func (u Unwritten) Lost() bool { return len(u.files) > 0 && u.unknown }

// says is the sentence for the user: "1 file isn't written to your project yet:
// big2.txt (no space left on device). "
func (u Unwritten) says() string {
	names := slices.Sorted(maps.Keys(u.files))
	why, one := u.why()
	list := slices.Clone(names[:min(3, len(names))])
	for i, f := range list {
		if w := u.files[f]; !one && w != "" {
			list[i] += " (" + w + ")"
		}
	}
	s := u.one("1 file isn't", fmt.Sprintf("%d files aren't", len(names))) + " written to your project yet: " + strings.Join(list, ", ")
	if n := len(names) - len(list); n > 0 {
		s += fmt.Sprintf(" and %d more", n)
	}
	if one && why != "" {
		s += " (" + why + ")"
	}
	return s + ". "
}

// why is the reason, and whether all have the same.
func (u Unwritten) why() (why string, one bool) {
	all := slices.Compact(slices.Sorted(maps.Values(u.files)))
	return all[len(all)-1], len(all) == 1
}

// one is what stands for a single file, or many for several.
func (u Unwritten) one(one, many string) string {
	if len(u.files) == 1 {
		return one
	}
	return many
}

// fix is what the user can do.
func (u Unwritten) fix() string {
	for _, why := range u.files {
		if why != "" && !strings.Contains(why, "no space left") && !strings.Contains(why, "quota") {
			return "Put that right"
		}
	}
	return "Make room"
}

// Question is asked before a stop that would lose it.
func (u Unwritten) Question() string {
	return u.says() + u.fix() + ", and " + u.one("it is", "they are") + " written without your doing; stop now, and " +
		u.one("it", "they") + " may never be. Stop anyway?"
}

// Stopped is said once the sandbox has stopped.
func (u Unwritten) Stopped() string {
	it := u.one("it", "them")
	switch {
	case len(u.files) == 0:
		return maybeMissing + "The next start looks for it."
	case u.unknown:
		return u.says() + "The next start looks for what the sandbox has of " + it + "."
	}
	if why, _ := u.why(); why == "" {
		return u.says() + "The next start writes " + it + "."
	}
	return u.says() + u.fix() + " and start again: " + u.one("it is", "they are") + " written then."
}

// Removed is said before the sandbox is removed with all it has.
func (u Unwritten) Removed() string {
	if len(u.files) == 0 {
		return maybeMissing + "It goes too."
	}
	return u.says() + u.one("It goes", "They go") + " too."
}

const maybeMissing = "What the sandbox wrote last may be missing in your project. "
