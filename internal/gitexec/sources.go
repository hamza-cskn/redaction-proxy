package gitexec

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"redactproxy/internal/fsproj"
)

// Git puts lines of several versions of a file together, in the real file: a
// merge, a revert, a rebase. What made a value a secret where somebody wrote it
// can be missing there. The projection has to know the versions that the lines
// are from, and those that git made of them on the way and that no file shows
// (fsproj.Projector.WhileGit).

// writing are the commands that change files of the workspace. A clone only
// adds a directory.
var writing = []string{"switch", "checkout", "reset", "restore", "stash", "merge", "rebase", "cherry-pick", "revert", "rm", "mv",
	"clean", "pull", "commit"}

// whileGit runs cmd, one of these commands, while the projection waits.
func (s *Server) whileGit(ctx context.Context, dir string, req Request, cmd *exec.Cmd) (err error) {
	f := s.sourcesOf(ctx, dir, req)
	ctx = context.WithoutCancel(ctx) // what git wrote until then is in the real files
	serr := s.cfg.WhileGit(ctx, func() fsproj.GitsWork {
		err = cmd.Run()
		if f == nil {
			return fsproj.GitsWork{}
		}
		f.after(ctx)
		return fsproj.GitsWork{Repo: f.repo, From: f.taken(ctx), Made: f.made(ctx), Labels: f.labels(ctx),
			Read: func(hashes []string) (map[string]string, error) { return f.texts(ctx, hashes) }}
	})
	if serr != nil {
		s.cfg.Log.Error("the workspace was not synced after git", "err", serr)
	}
	return err
}

// sources are the commits that a command takes lines from.
type sources struct {
	s    *Server
	root string // the repository's directory
	repo string // and that in the workspace
	head string // HEAD before the command
	refs string // every commit there was, as rev-list leaves it out
	// sides are joined with head. Of picks the command makes the change again,
	// or takes it back; a stash is one with a parent for the index and maybe
	// one for new files.
	sides, picks, stashes []string
	names                 []string // of the sides, as the command has them
	pull, index           bool     // its other side is known afterwards; it writes the index by itself
}

// maxPicks bounds the commits whose versions are looked at. The lines of the
// others are read as those that no version has.
const maxPicks = "2000"

// sourcesOf returns what a command takes lines from, nil for one that brings
// whole versions only. It is asked before the command runs: afterwards HEAD~1
// is another commit.
func (s *Server) sourcesOf(ctx context.Context, dir string, req Request) *sources {
	sub, args := req.Args[0], req.Paths
	has := func(opts ...string) bool {
		return slices.ContainsFunc(req.Opts, func(o string) bool { return slices.Contains(opts, o) })
	}
	f := &sources{s: s, root: s.repoOf(dir), pull: sub == "pull"}
	rel, _ := filepath.Rel(s.cfg.WorkTree, f.root)
	f.repo = filepath.ToSlash(rel)
	switch sub {
	case "merge", "pull", "rebase", "cherry-pick", "revert":
	case "checkout", "restore": // one side of a conflict, under the name of the other
		if !has("--ours", "--theirs") {
			return nil
		}
	case "stash":
		if len(args) == 0 || args[0] != "pop" && args[0] != "apply" {
			return nil
		}
		f.index = has("--index")
	case "commit": // the last step of a merge can bring back what git had put aside
		if f.state("MERGE_AUTOSTASH") == "" {
			return nil
		}
	default:
		return nil
	}
	if f.head = f.commit(ctx, "HEAD"); f.head == "" {
		return nil // nothing to put together yet
	}
	refs, _ := f.git(ctx, "", "rev-parse", "--not", "--all", "HEAD")
	f.refs = string(refs)
	f.underWay()
	switch sub {
	case "merge":
		f.names = args
		if len(args) == 0 {
			args = []string{"@{upstream}"}
			name, _ := f.git(ctx, "", "rev-parse", "--symbolic-full-name", args[0])
			f.names = strings.Fields(string(name))
		}
		for _, a := range args {
			f.sides = append(f.sides, f.commits(ctx, "--no-walk", a)...)
		}
	case "cherry-pick", "revert":
		for _, a := range args {
			f.picks = append(f.picks, f.commits(ctx, "--no-walk", a)...) // a range is walked
		}
	case "rebase":
		onto := ""
		for i, a := range req.Args {
			if v, ok := strings.CutPrefix(a, "--onto="); ok {
				onto = v
			} else if a == "--onto" && i+1 < len(req.Args) {
				onto = req.Args[i+1]
				if j := slices.Index(args, onto); j >= 0 {
					args = slices.Delete(slices.Clone(args), j, j+1)
				}
			}
		}
		from, branch := "@{upstream}", "HEAD"
		if len(args) > 0 && !has("--root") {
			from, args = args[0], args[1:]
		}
		if len(args) > 0 {
			branch = args[0]
		}
		if has("--root") {
			f.picks = append(f.picks, f.commits(ctx, "--no-merges", branch)...)
		} else {
			f.picks = append(f.picks, f.commits(ctx, "--no-merges", branch, "^"+from)...)
			f.sides = append(f.sides, f.commits(ctx, "--no-walk", from)...)
		}
		if onto != "" {
			f.sides = append(f.sides, f.commits(ctx, "--no-walk", onto)...)
		}
	case "stash":
		which := "stash@{0}"
		if len(args) > 1 {
			if which = args[1]; strings.Trim(which, "0123456789") == "" {
				which = "stash@{" + which + "}"
			}
		}
		if id := f.commit(ctx, which); id != "" {
			f.stashes = append(f.stashes, id)
		}
	}
	return f
}

// git is the output of a command that reads the repository.
func (f *sources) git(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := f.s.command(ctx, f.root, args)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.Output()
}

// commits is what rev-list says of args: nothing if one is no revision.
func (f *sources) commits(ctx context.Context, args ...string) []string {
	out, _ := f.git(ctx, "", slices.Concat([]string{"rev-list", "--max-count=" + maxPicks}, args, []string{"--"})...)
	return strings.Fields(string(out))
}

func (f *sources) commit(ctx context.Context, rev string) string {
	if c := f.commits(ctx, "--no-walk", rev); len(c) > 0 {
		return c[0]
	}
	return ""
}

// state is the content of a file in which git keeps what is under way.
func (f *sources) state(file string) string {
	b, _ := os.ReadFile(filepath.Join(f.root, ".git", file))
	return string(b)
}

// named are the commits in such a file: a hash alone, or in a list behind the
// word for what to do with it.
var named = regexp.MustCompile(`(?m)^(?:[a-z]+ (?:-[Cc] )?)?([0-9a-f]{7,64})\b`)

// underWay adds the commits of a merge, a rebase or a list of commits that
// stopped at a conflict, and what git put aside for it.
func (f *sources) underWay() {
	for file, to := range map[string]*[]string{"MERGE_HEAD": &f.sides, "CHERRY_PICK_HEAD": &f.picks, "REVERT_HEAD": &f.picks,
		"REBASE_HEAD": &f.picks, "sequencer/todo": &f.picks, "rebase-merge/git-rebase-todo": &f.picks,
		"MERGE_AUTOSTASH": &f.stashes, "rebase-merge/autostash": &f.stashes} {
		for _, m := range named.FindAllStringSubmatch(f.state(file), -1) {
			*to = append(*to, m[1])
		}
	}
}

// after adds what a command turned out to take: what a pull brought.
func (f *sources) after(ctx context.Context) {
	if !f.pull {
		return
	}
	for l := range strings.Lines(f.state("FETCH_HEAD")) {
		if id, what, _ := strings.Cut(l, "\t"); !strings.HasPrefix(what, "not-for-merge") {
			f.sides = append(f.sides, id)
			f.picks = append(f.picks, f.commits(ctx, "--no-merges", f.head, "^"+id)...) // it may rebase
		}
	}
}

var (
	raw     = []string{"--raw", "--no-abbrev", "--no-renames", "--no-ext-diff", "-z"}
	rawLine = regexp.MustCompile(`:([0-7]{6}) ([0-7]{6}) ([0-9a-f]+) ([0-9a-f]+) [A-Z][0-9]*\x00([^\x00]+)\x00`)
	treeRE  = regexp.MustCompile(`([0-7]{6}) blob ([0-9a-f]+)\t([^\x00]+)\x00`)
)

// versions are the hashes of files' versions, by the file's path in the
// workspace.
type versions map[string][]string

// add adds the version of a regular file, whose path is the repository's.
func (f *sources) add(to versions, mode, hash, file string) {
	if !strings.HasPrefix(mode, "100") {
		return
	}
	if file = path.Join(f.repo, file); !slices.Contains(to[file], hash) {
		to[file] = append(to[file], hash)
	}
}

// changed adds the versions in a list of changes, those before too if both.
func (f *sources) changed(to versions, both bool, list []byte) {
	for _, m := range rawLine.FindAllStringSubmatch(string(list), -1) {
		if both {
			f.add(to, m[1], m[3], m[5])
		}
		f.add(to, m[2], m[4], m[5])
	}
}

// changes lists what each of the commits changed.
func (f *sources) changes(ctx context.Context, commits []string) []byte {
	if len(commits) == 0 {
		return nil
	}
	out, _ := f.git(ctx, strings.Join(commits, "\n"), slices.Concat([]string{"-c", "log.showRoot=true", "log", "--stdin",
		"--no-walk=unsorted", "-m", "--format="}, raw)...)
	return out
}

// taken lists the versions that the command took lines from.
func (f *sources) taken(ctx context.Context) versions {
	from := versions{}
	diff := func(a, b string) {
		out, _ := f.git(ctx, "", slices.Concat([]string{"diff"}, raw, []string{a, b, "--"})...)
		f.changed(from, true, out)
	}
	for _, side := range f.sides {
		diff(f.head, side)
	}
	f.changed(from, true, f.changes(ctx, f.picks))
	for _, st := range f.stashes {
		diff(st+"^1", st)
		diff(st+"^1", st+"^2") // the index
		out, _ := f.git(ctx, "", "ls-tree", "-r", "-z", st+"^3")
		for _, m := range treeRE.FindAllStringSubmatch(string(out), -1) {
			f.add(from, m[1], m[2], m[3])
		}
	}
	return from
}

// made lists the versions in the commits that the command made, and in the
// index if it writes that by itself. A file has the last of them at most.
func (f *sources) made(ctx context.Context) versions {
	made := versions{}
	old := f.refs
	for _, id := range f.sides {
		old += "^" + id + "\n" // a pull brought it
	}
	out, _ := f.git(ctx, old, "rev-list", "--stdin", "--max-count="+maxPicks, "HEAD")
	f.changed(made, false, f.changes(ctx, strings.Fields(string(out))))
	if f.index {
		out, _ := f.git(ctx, "", slices.Concat([]string{"diff", "--cached"}, raw, []string{"HEAD", "--"})...)
		f.changed(made, false, out)
	}
	return made
}

// labels lists what git writes behind the marks of a conflict, besides the
// file's name and a hash alone.
func (f *sources) labels(ctx context.Context) []string {
	labels := append([]string{"HEAD", "Updated upstream", "Stashed changes"}, f.names...)
	if len(f.picks) > 0 {
		out, _ := f.git(ctx, strings.Join(f.picks, "\n"), "log", "--stdin", "--no-walk=unsorted", "-z", "--format=%h%n%B")
		for c := range strings.SplitSeq(string(out), "\x00") {
			id, message, _ := strings.Cut(c, "\n")
			subject, _, _ := strings.Cut(message, "\n")
			labels = append(labels, id+" ("+subject+")", "parent of "+id+" ("+subject+")")
		}
	}
	return labels
}

// maxVersion is how large a version is read: no larger file is projected.
const maxVersion = 16 << 20

// texts returns the content of blobs by their hash.
func (f *sources) texts(ctx context.Context, hashes []string) (map[string]string, error) {
	texts := map[string]string{}
	if len(hashes) == 0 {
		return texts, nil
	}
	cmd := f.s.command(ctx, f.root, []string{"cat-file", "--batch"})
	cmd.Stdin = strings.NewReader(strings.Join(hashes, "\n") + "\n")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	for r := bufio.NewReader(out); ; {
		head, err := r.ReadString('\n') // <hash> blob <size>, or <hash> missing
		if err != nil {
			break
		}
		h := strings.Fields(head)
		if len(h) != 3 {
			continue
		}
		size, _ := strconv.ParseInt(h[2], 10, 64)
		var b bytes.Buffer
		if size > maxVersion {
			io.CopyN(io.Discard, r, size)
		} else if _, err := io.CopyN(&b, r, size); err == nil {
			texts[h[0]] = b.String()
		}
		r.Discard(1) // a line break
	}
	return texts, cmd.Wait()
}
