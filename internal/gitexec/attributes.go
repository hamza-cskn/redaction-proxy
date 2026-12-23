package gitexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// An attributes file changes what git writes into the working tree, and what it
// reads there. The sandbox writes .gitattributes, and each commit it checks out
// has its own:
//   - working-tree-encoding: a checkout writes the file in UTF-16, UTF-32 or
//     EBCDIC, and no rule finds the password in it. The other way round git
//     takes a file for one in that encoding, and its diff shows two bytes of
//     the password as one Chinese character.
//   - ident: the hash of the content goes into the file.
//   - conflict-marker-size: the projection doesn't know git's own lines again.
//
// So these don't hold for the proxy's git. Only one file goes before a
// .gitattributes, .git/info/attributes, and that one is the user's: whoever
// commits on the host while the sandbox's git runs needs it as it is, or files
// in UTF-16 go into the commit as raw bytes. So git gets a common directory of
// ours for the one command (GIT_COMMON_DIR), as with several worktrees: links
// to what the .git has, and attributes of our own. HEAD, the index and the refs
// git takes from the .git itself. Nothing of the user's is written, so nothing
// has to be put back after a crash.
const noAttributes = "\n* !working-tree-encoding !ident !conflict-marker-size\n"

// withoutFiles are the commands that neither read nor write files of the
// workspace. They get no such directory: git doesn't know there that HEAD is on
// a branch, and would rename that branch without HEAD, or fetch into it. And
// rev-parse says where the common directory is.
var withoutFiles = []string{"branch", "fetch", "push", "clone", "version", "rev-parse"}

// commonDir makes the directory for the repository in root. done takes it away
// again.
func commonDir(root string) (dir string, done func(), err error) {
	git, err := filepath.Abs(filepath.Join(root, ".git"))
	if err != nil {
		return "", nil, err
	}
	if dir, err = os.MkdirTemp("", "redactproxy-git-"); err != nil {
		return "", nil, err
	}
	link := func(sub string, but []string, more ...string) error {
		files, err := os.ReadDir(filepath.Join(git, sub))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		for _, f := range files {
			more = append(more, f.Name())
		}
		for _, n := range more {
			if slices.Contains(but, n) {
				continue
			}
			if err := os.Symlink(filepath.Join(git, sub, n), filepath.Join(dir, sub, n)); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
		}
		return nil
	}
	attributes, err := os.ReadFile(filepath.Join(git, "info", "attributes"))
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	err = errors.Join(err, os.Mkdir(filepath.Join(dir, "info"), 0o755))
	// The last two git may make: a link makes them in the .git.
	err = errors.Join(err, link("", []string{"info", "HEAD"}, "shallow", "rr-cache"), link("info", []string{"attributes"}))
	err = errors.Join(err, os.WriteFile(filepath.Join(dir, "info", "attributes"), append(attributes, noAttributes...), 0o644))
	if err != nil {
		os.RemoveAll(dir)
		return "", nil, err
	}
	there := func(name string) bool {
		_, err := os.Lstat(filepath.Join(dir, name))
		return err == nil
	}
	return dir, func() {
		// "pull --unshallow" deletes the list of the commits whose parents are
		// missing. It got the link only.
		if there("objects") && !there("shallow") {
			os.Remove(filepath.Join(git, "shallow"))
		}
		os.RemoveAll(dir)
	}, nil
}

// use has cmd take what several worktrees share from dir. What git starts in
// the background to tidy up would still run when dir is gone.
func use(dir string, cmd *exec.Cmd) *exec.Cmd {
	cmd.Env = append(cmd.Env, "GIT_COMMON_DIR="+dir)
	cmd.Args = slices.Insert(cmd.Args, 1, "-c", "gc.auto=0", "-c", "maintenance.auto=false")
	return cmd
}

// encoded returns the files of the repository in root that an attributes file
// gives an encoding, by what stands on the disk: in that encoding, or in UTF-8.
// Few repositories have one, and one search tells. list prints the files to
// look at.
func (s *Server) encoded(ctx context.Context, root string, list *exec.Cmd) (in, not []string, err error) {
	own, _ := os.ReadFile(filepath.Join(root, ".git", "info", "attributes"))
	const attribute = "working-tree-encoding"
	if !bytes.Contains(own, []byte(attribute)) &&
		s.command(ctx, root, []string{"grep", "-q", "--untracked", "-F", "-e", attribute, "--", ":(glob,icase)**/.gitattributes"}).Run() != nil {
		return nil, nil, nil
	}
	files, err := list.Output()
	if err != nil {
		return nil, nil, err
	}
	check := s.command(ctx, root, []string{"check-attr", "-z", "--stdin", attribute})
	check.Stdin = bytes.NewReader(files)
	out, err := check.Output()
	if err != nil {
		return nil, nil, err
	}
	for of := range slices.Chunk(strings.Split(string(out), "\x00"), 3) { // the file, the attribute, its value
		if len(of) < 3 || slices.Contains([]string{"unspecified", "unset", "set", "utf-8", "utf8"}, strings.ToLower(of[2])) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, of[0]))
		switch {
		case err != nil:
		case utf8.Valid(b) && bytes.IndexByte(b, 0) < 0:
			not = append(not, of[0])
		default:
			in = append(in, of[0])
		}
	}
	return in, not, nil
}

// onFiles prepares cmd, a command that reads or writes files of the workspace,
// and returns how to run it: with attributes of our own, and with a look at what
// git wrote, whose notes go to stderr. done comes after it. why is set if the
// command can't run here.
func (s *Server) onFiles(ctx context.Context, dir string, req Request, cmd *exec.Cmd, stderr *capped) (run func() error, done func(), why, err error) {
	root := s.repoOf(dir)
	common, done, err := commonDir(root)
	if err != nil {
		return nil, nil, nil, err
	}
	use(common, cmd)
	// Without its encoding, git would take a file that is in one into a commit
	// as raw bytes, and write UTF-8 in its place.
	var before []string
	files, writes := filesOf(req)
	if files != nil {
		var in []string
		list := s.command(ctx, dir, slices.Concat([]string{"ls-files", "-z", "--full-name"}, files))
		in, before, err = s.encoded(ctx, root, use(common, list))
		if err == nil && len(in) > 0 {
			why = fmt.Errorf("%s stands on the disk in the encoding that an attributes file gives it (working-tree-encoding). "+
				"The git of this sandbox doesn't convert files: run this command on the host", in[0])
		}
		if err != nil || why != nil {
			done()
			return nil, nil, why, err
		}
	}
	if !slices.Contains(writing, req.Args[0]) {
		return cmd.Run, done, nil, nil
	}
	return func() error {
		err := s.guardJars(ctx, root, req.Args[0] == "stash", func() error {
			err := cmd.Run()
			s.bringBack(ctx, root, common, stderr, err != nil)
			return err
		}, stderr)
		if !writes {
			return err
		}
		ctx := context.WithoutCancel(ctx) // git may have written until then
		_, now, _ := s.encoded(ctx, root, s.command(ctx, root, []string{"ls-files", "-z"}))
		for _, f := range now {
			if !slices.Contains(before, f) {
				fmt.Fprintf(stderr, "redactproxy: %s: written in UTF-8, not in the encoding that an attributes file gives it. "+
					"On the host, delete it and check it out again\n", f)
			}
		}
		return err
	}, done, nil, nil
}

// filesOf returns what ls-files has to list for encoded: the files that a
// command takes into the repository, or may write out of it (writes). It is nil
// for a command that does neither.
func filesOf(req Request) (list []string, writes bool) {
	has := func(opts ...string) bool {
		return slices.ContainsFunc(req.Opts, func(o string) bool { return slices.Contains(opts, o) })
	}
	paths := req.Paths
	if len(paths) == 0 {
		paths = []string{":/"}
	}
	changed, all := slices.Concat([]string{"-m", "-o", "--exclude-standard", "--"}, paths), []string{"--", ":/"}
	switch req.Args[0] {
	case "add":
		return changed, false
	case "commit":
		if has("-a", "--all", "-am") || len(req.Paths) > 0 {
			return changed, false
		}
		return nil, false
	case "stash":
		switch {
		case len(req.Paths) == 0 || req.Paths[0] == "push":
			return []string{"-m", "-o", "--exclude-standard", "--", ":/"}, false
		case req.Paths[0] == "pop" || req.Paths[0] == "apply":
			return all, true
		}
		return nil, false
	case "switch", "checkout":
		if len(req.Paths) == 1 && has("-c", "--create", "-C", "--force-create", "-b", "-B") {
			return nil, false // a new branch, here
		}
		return all, true
	case "reset":
		if has("--hard", "--merge", "--keep") {
			return all, true
		}
	case "restore":
		if !has("--staged", "-S") || has("--worktree", "-W") {
			return all, true
		}
	case "merge", "rebase", "cherry-pick", "revert", "pull":
		return all, true
	}
	return nil, false
}
