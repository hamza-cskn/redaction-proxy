package gitexec

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"redactproxy/internal/anycase"
)

// gone finds what git says of a file that it saw by a name and that isn't there then.
var gone = regexp.MustCompile(`(?m)^error: unable to (?:unlink old '(.+)'|create file (.+)): No such file or directory$`)

// bringBack writes the files that git has deleted and could not replace, going by what
// it said. common is what the command had for the repository's common directory.
//
// Of a folder that a Mac shares with a container Linux remembers for a second what a
// name led to. Where a branch has README.md in the place of Readme.md, git looks for
// the new one, which that disk finds, deletes the old one, finds the new one still, and
// can't put its own there. It goes over to the branch all the same, and the user has
// neither: the next "commit -a" deleted it for everybody. A merge ends there (failed).
// So each is written as the index has it.
func (s *Server) bringBack(ctx context.Context, root, common string, stderr *capped, failed bool) {
	names := map[string]bool{}
	for _, m := range gone.FindAllStringSubmatch(stderr.String(), -1) {
		names[anycase.Fold(m[1]+m[2])] = true
	}
	if len(names) == 0 {
		return
	}
	ctx = context.WithoutCancel(ctx) // git may have deleted until then
	list, _ := use(common, s.command(ctx, root, []string{"ls-files", "-z"})).Output()
	var files strings.Builder
	for f := range strings.SplitSeq(string(list), "\x00") {
		if names[anycase.Fold(f)] {
			files.WriteString(f + "\x00")
		}
	}
	if files.Len() == 0 {
		return
	}
	var err error
	for range 3 {
		time.Sleep(time.Second)
		cmd := use(common, s.command(ctx, root, []string{"checkout-index", "-q", "-u", "-z", "--stdin"})) // what is there stays
		cmd.Stdin = strings.NewReader(files.String())
		if err = cmd.Run(); err == nil {
			break
		}
	}
	note := "the files that git could not write are there now"
	if err != nil {
		note = `files that git names here are missing: "git status" lists them, "git restore" writes them`
		s.cfg.Log.Error("what git deleted is not back", "err", err)
	} else if failed {
		note = "on this folder's disk names that differ in case only are one, and git can't put the one in the place of the other in this sandbox. " +
			"The files that it names are there again, and what else it has changed stays so. The user can run this command on the host"
	}
	fmt.Fprintf(stderr, "redactproxy: %s\n", note)
}
