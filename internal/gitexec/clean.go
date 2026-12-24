package gitexec

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var cleanFlags = regexp.MustCompile(`^-[fdnqxX]{2,}$`)

// apart writes the short options of "git clean" one by one: build scripts have them
// together in any order (-fdx, -xfd).
func apart(args []string) (out []string) {
	for i, a := range args {
		if a == "--" {
			return append(out, args[i:]...)
		} else if !cleanFlags.MatchString(a) {
			out = append(out, a)
			continue
		}
		for _, o := range a[1:] {
			out = append(out, "-"+string(o))
		}
	}
	return out
}

// cleanIgnored is what -x and -X ask of "git clean": the ignored files. Those that the
// sandbox made are deleted there (fsproj.Projector.CleanOwn). The user's are not: most of
// them the sandbox never saw, and git keeps no copy. rest is what is left for git, which
// gets neither option; with -X that is nothing.
func (s *Server) cleanIgnored(ctx context.Context, c Call, req Request) (rest Request, reply Reply, more bool, err error) {
	has := func(short, long string) bool {
		return slices.Contains(req.Opts, short) || slices.Contains(req.Opts, long)
	}
	dry := has("-n", "--dry-run")
	switch {
	case has("-x", "") && has("-X", ""):
		return req, reply, false, errors.New("options '-x' and '-X' cannot be used together")
	case !dry && !has("-f", "--force"):
		return req, reply, false, errors.New("clean.requireForce is true and -f not given: refusing to clean")
	case s.cfg.CleanOwn == nil:
		return req, reply, false, errors.New("git clean: ignored files are not deleted in this sandbox")
	}
	at := req.Dir
	if !filepath.IsAbs(at) {
		at = filepath.Join(c.Dir, at)
	}
	if at, err = filepath.Rel(s.cfg.Sandbox, at); err != nil {
		return req, reply, false, err
	}
	var paths []string
	for _, p := range req.Paths {
		if strings.ContainsAny(p, `*?[\`) || strings.HasPrefix(p, ":") {
			return req, reply, false, fmt.Errorf("argument %q: name the files for -x and -X without a pattern in this sandbox", p)
		}
		paths = append(paths, filepath.Join(at, p))
	}
	if len(paths) == 0 && at != "." {
		paths = []string{at}
	}
	removed, err := s.cfg.CleanOwn(ctx, paths, has("-d", ""), dry)
	if err != nil {
		return req, reply, false, err
	}
	says := "Removing "
	if dry {
		says = "Would remove "
	}
	for _, f := range removed {
		if name, err := filepath.Rel(at, f); err == nil && !has("-q", "--quiet") {
			reply.Stdout += says + name + f[len(strings.TrimSuffix(f, "/")):] + "\n"
		}
	}
	req.Args = slices.DeleteFunc(slices.Clone(req.Args), func(a string) bool { return a == "-x" })
	return req, reply, has("-x", ""), nil
}
