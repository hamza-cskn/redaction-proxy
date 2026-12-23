package gitexec

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A pull waits for the network, up to ten minutes. The sandbox's files go to
// the disk meanwhile and the user's come to it: the projection stands still only
// while git changes the workspace.
func TestFilesFlowWhileAPullWaits(t *testing.T) {
	asked, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	o := newOrigin(t, httpsRemote, func(_ *origin, cfg *Config) {
		dial := cfg.Dial
		cfg.Dial = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
			once.Do(func() { close(asked); <-answer })
			return dial(ctx, host, port)
		}
	})
	o.push("theirs.txt", "from the remote\n")
	reply := make(chan Reply, 1)
	go func() { reply <- o.run("pull", "origin", "main") }()
	<-asked
	o.write(o.proj, "mine.txt", "from the sandbox\n")
	o.write(o.real, "users.txt", "from the user\n")
	synced := make(chan error, 1)
	go func() { synced <- o.s.cfg.Sync(t.Context()) }()
	select {
	case err := <-synced:
		if err != nil {
			t.Error(err)
		}
		if got := o.read(o.real, "mine.txt") + o.read(o.proj, "users.txt"); got != "from the sandbox\nfrom the user\n" {
			t.Errorf("while the pull waits, the files have %q", got)
		}
	case <-time.After(30 * time.Second):
		t.Error("the projection waits for the network")
	}
	// What is written last, right before the answer, is there when git merges:
	// it doesn't write over it.
	o.write(o.proj, "theirs.txt", "the sandbox has one too\n")
	close(answer)
	if r := <-reply; r.Code == 0 || !strings.Contains(r.Stderr, "theirs.txt") {
		t.Errorf("a pull over a new file of the sandbox's: %+v", r)
	}
	if got := o.read(o.real, "theirs.txt"); got != "the sandbox has one too\n" {
		t.Errorf("theirs.txt has %q", got)
	}
}

// What turns up in the workspace while the network is asked counts: the pull that
// is left doesn't run beside a directory of the proxy's own.
func TestPullLooksAgainAfterTheFetch(t *testing.T) {
	var fetched bool
	o := newOrigin(t, httpsRemote, func(_ *origin, cfg *Config) {
		dial := cfg.Dial
		cfg.Dial = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
			fetched = true
			return dial(ctx, host, port)
		}
		cfg.Barred = func() error {
			if fetched {
				return errors.New("the store is in the workspace")
			}
			return nil
		}
	})
	o.push("theirs.txt", "from the remote\n")
	if r := o.run("pull", "origin", "main"); r.Code == 0 || !strings.Contains(r.Stderr, "the store is in the workspace") {
		t.Errorf("pull: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(o.real, "theirs.txt")); err == nil {
		t.Error("git has written")
	}
}

// Git reaches a remote through this server. What it writes into the repository
// names the remote as the user's own git does, and never this server or what
// lets the user in: the message of a merge goes to everybody with the next push.
func TestRemoteAsTheRepositoryNamesIt(t *testing.T) {
	const pass = "abc" + "123"
	for url, want := range map[string]string{
		"https://example.com/repo.git":                    "https://example.com/repo",
		"https://example.com/team/repo.git/":              "https://example.com/team/repo",
		"https://user:" + pass + "@example.com:8443/repo": "https://example.com:8443/repo",
		"https://user:p@" + pass + "@example.com/a@b.git": "https://example.com/a@b",
		"http://" + pass + "@example.com":                 "http://example.com",
		"ssh://git@example.com:2222/team/repo.git":        "ssh://example.com:2222/team/repo",
		"git@example.com:team/repo.git":                   "example.com:team/repo",
		"example.com:repo":                                "example.com:repo",
	} {
		if got := parseTarget("origin", url).address(); got != want {
			t.Errorf("%s is named %s, want %s", url, got, want)
		}
	}
	o := newOriginAhead(t, httpsRemote, map[string]string{"ours.txt": "1\n"}, nil)
	o.push("theirs.txt", "1\n")
	o.git("fetch")
	o.git("fetch", "origin", "main")
	o.git("merge", "--no-edit", "FETCH_HEAD")
	o.push("theirs.txt", "2\n")
	o.git("pull", "--no-rebase", "origin", "main")
	o.git("push", "-u", "origin", "main")
	o.git("clone", httpsRemote, "copy")
	if got := o.remoteGit("log", "--merges", "--format=%s", "main"); got != strings.Repeat("Merge branch 'main' of https://example.com/repo\n", 2) {
		t.Errorf("the remote has the merges\n%s", got)
	}
	for _, repo := range []string{o.real, filepath.Join(o.real, "copy")} {
		text := o.host("-C", repo, "log", "--all", "--format=%B")
		err := filepath.WalkDir(filepath.Join(repo, ".git"), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.Contains(path, "/objects/") {
				return err
			}
			b, err := os.ReadFile(path)
			text += string(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		for l := range strings.Lines(text) {
			if strings.Contains(l, "127.0.0.1") || strings.Contains(l, o.token) {
				t.Errorf("the repository has %q", l)
			}
		}
	}
}

// hashes are those that git prints of commits: two repositories have others.
var hashes = regexp.MustCompile(`\b[0-9a-f]{7,40}\b`)

// push puts a commit with the file f on the remote's main.
func (o *origin) push(f, content string) {
	o.t.Helper()
	other := filepath.Join(filepath.Dir(o.bare), "work")
	if _, err := exec.Command("git", "-C", other, "rev-parse").Output(); err != nil {
		o.host("clone", "-q", o.bare, other)
	}
	o.write(other, f, content)
	o.host("-C", other, "add", "-A")
	o.host("-C", other, "commit", "-q", "-m", "their "+f)
	o.host("-C", other, "push", "-q", "origin", "HEAD:main")
}

// A pull ends as the user's own does, though a fetch goes before it: the same
// commits, branches, files and settings, and the same said about it.
func TestPullIsGits(t *testing.T) {
	commit := func(p *projected, f, content string) {
		p.write(p.real, f, content)
		p.host("add", "-A")
		p.host("commit", "-q", "-m", "our "+f)
	}
	ours := func(p *projected) { commit(p, "ours.txt", "1\n") }
	conflict := func(p *projected) { commit(p, "theirs.txt", "ours\n") }
	upstream := func(p *projected) {
		p.host("config", "branch.main.remote", "origin")
		p.host("config", "branch.main.merge", "refs/heads/main")
	}
	for _, c := range []struct {
		name    string
		prepare func(p *projected)
		args    string // commands, with ";" between them
		early   string // what the user runs before the last one: git refuses that before it asks the remote
	}{
		{name: "nothing said", prepare: upstream, args: "pull"},
		{name: "no upstream", args: "pull"},
		{name: "no upstream, the remote alone", args: "pull origin"},
		{name: "forward", args: "pull origin main"},
		{name: "twice", args: "pull origin main; pull origin main"},
		{name: "options behind the names", args: "pull origin main --ff-only -q"},
		{name: "behind two dashes", args: "pull --no-edit -- origin main"},
		{name: "into the branch", args: "pull origin main:main"},
		{name: "into another branch", args: "pull origin main:theirs"},
		{name: "into another branch, by force", args: "pull origin +main:refs/heads/theirs"},
		{name: "by its whole name", args: "pull origin refs/heads/main"},
		{name: "a tag", args: "pull origin tag v1"},
		{name: "with tags", args: "pull --tags origin main"},
		{name: "without tags", args: "pull --no-tags origin main"},
		{name: "pruned", prepare: func(p *projected) { p.host("update-ref", "refs/remotes/origin/gone", "HEAD") }, args: "pull --prune origin main"},
		{name: "both have commits", prepare: ours, args: "pull --no-rebase --no-edit origin main"},
		{name: "and nothing is said of how", prepare: ours, args: "pull origin main"},
		{name: "and only forward", prepare: ours, args: "pull --ff-only origin main"},
		{name: "rebased", prepare: ours, args: "pull --rebase origin main"},
		{name: "rebased with a change put aside", prepare: func(p *projected) { ours(p); p.write(p.real, "README.md", "changed\n") }, args: "pull --rebase --autostash origin main"},
		{name: "rebased over a change", prepare: func(p *projected) { ours(p); p.write(p.real, "README.md", "changed\n") }, args: "pull --rebase origin main", early: "fetch origin main"},
		{name: "a merge though it could go forward", args: "pull --no-ff --no-edit origin main"},
		{name: "a merge into another branch", prepare: func(p *projected) { p.host("switch", "-q", "-c", "feature"); ours(p) }, args: "pull --no-rebase origin main"},
		{name: "a merge without a branch", prepare: func(p *projected) { ours(p); p.host("switch", "-q", "--detach") }, args: "pull --no-rebase origin main"},
		{name: "a merge of a tag with a message", prepare: ours, args: "pull --no-rebase origin tag v2"},
		{name: "a merge that the user commits", prepare: ours, args: "pull --no-rebase --no-commit origin main; commit --no-edit"},
		{name: "a merge of what a fetch brought", prepare: ours, args: "fetch origin main; merge --no-edit FETCH_HEAD"},
		{name: "squashed", prepare: ours, args: "pull --no-rebase --squash origin main"},
		{name: "a conflict", prepare: conflict, args: "pull --no-rebase --no-edit origin main"},
		{name: "a conflict, and again", prepare: conflict, args: "pull --no-rebase --no-edit origin main; pull --no-rebase origin main", early: "fetch origin main"},
		{name: "a conflict in a rebase", prepare: conflict, args: "pull --rebase origin main"},
		{name: "no such branch", args: "pull origin nothing"},
		{name: "the last commit only", args: "pull --depth 1 --allow-unrelated-histories --no-rebase --no-edit origin main"},
		{name: "the last commit only, in one word", args: "pull --depth=1 --allow-unrelated-histories --no-rebase --no-edit origin main"},
		{name: "all, of a repository that has all", args: "pull --unshallow origin main"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := newOrigin(t, httpsRemote, func(o *origin, _ *Config) {
				if c.prepare != nil {
					c.prepare(o.projected)
				}
			})
			users := &projected{t: t, real: filepath.Join(t.TempDir(), "users")}
			users.s = New(Config{WorkTree: users.real, UserName: o.s.cfg.UserName, UserEmail: o.s.cfg.UserEmail, Log: o.s.cfg.Log}, o.s.engine)
			if out, err := exec.Command("cp", "-a", o.real, users.real).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			o.push("theirs.txt", "one\n")
			o.push("theirs.txt", "two\n")
			work := filepath.Join(filepath.Dir(o.bare), "work")
			o.host("-C", work, "tag", "v1")
			o.host("-C", work, "tag", "-a", "-m", "the second", "v2")
			o.host("-C", work, "push", "-q", "origin", "v1", "v2")
			// Each has its own directory, commits and way to the remote.
			names := strings.NewReplacer(users.real, "", o.real, "", httpsRemote, "REMOTE", strings.TrimSuffix(httpsRemote, ".git"), "REMOTE",
				"file://"+strings.TrimSuffix(o.bare, ".git"), "REMOTE")
			plain := func(s string) []string {
				lines := strings.Split(hashes.ReplaceAllString(names.Replace(s), "#"), "\n")
				// Of the tags that a fetch brought besides, the next one says nothing.
				return slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "#\tnot-for-merge\ttag") })
			}
			// What a fetch lists has an order that depends on what it was asked
			// for, and one more line where no branch is named to write.
			said := func(s string) string {
				lines := slices.DeleteFunc(plain(s), func(l string) bool { return strings.HasSuffix(l, "-> FETCH_HEAD") })
				slices.Sort(lines)
				return strings.Join(lines, "\n")
			}
			state := func(p *projected) []string {
				b, _ := os.ReadFile(filepath.Join(p.real, ".git/FETCH_HEAD"))
				message, _ := os.ReadFile(filepath.Join(p.real, ".git/MERGE_MSG"))
				all := plain(strings.Join(p.state(), "\n") + "\nFETCH_HEAD:\n" + string(b) + "\nMERGE_MSG:\n" + string(message))
				for _, ref := range []string{"HEAD", "main"} {
					all = append(all, plain(ref+"'s log:\n"+p.host("log", "-g", "--format=%gs", ref))...)
				}
				return all
			}
			ofUser := func(args []string) (stdout, stderr string, code int) {
				cmd := users.s.command(t.Context(), users.real, args)
				cmd.Args = slices.Insert(cmd.Args, 1, "-c", "url.file://"+o.bare+".insteadOf="+httpsRemote)
				cmd.Env = append(cmd.Env, "GIT_ALLOW_PROTOCOL=file")
				var out, err strings.Builder
				cmd.Stdout, cmd.Stderr = &out, &err
				cmd.Run()
				return out.String(), err.String(), cmd.ProcessState.ExitCode()
			}
			lines := strings.Split(c.args, "; ")
			for i, line := range lines {
				before := ""
				if i == len(lines)-1 && c.early != "" {
					_, before, _ = ofUser(strings.Fields(c.early))
				}
				got := o.run(strings.Fields(line)...)
				stdout, stderr, code := ofUser(strings.Fields(line))
				if got.Code != code {
					t.Errorf("git %s ends with %d, the user's with %d", line, got.Code, code)
				}
				for _, s := range [][2]string{{got.Stdout, stdout}, {got.Stderr, before + stderr}} {
					if got, want := said(s[0]), said(s[1]); got != want {
						t.Errorf("git %s says\n%s\nthe user's says\n%s", line, got, want)
					}
				}
				if got, want := state(o.projected), state(users); !slices.Equal(got, want) {
					t.Errorf("after git %s:\n%s\nafter the user's:\n%s", line, strings.Join(without(got, want), "\n"), strings.Join(without(want, got), "\n"))
				}
			}
		})
	}
}

// Git's pull hands its arguments to a fetch, without the "--" that says that
// no option follows. A filter would make the user's repository one that has a
// part of its commits.
func TestNoOptionBehindTwoDashes(t *testing.T) {
	for _, args := range []string{
		"pull -- origin --filter=blob:none", "pull origin -- --set-upstream main", "pull -- origin main --upload-pack=true",
		"fetch -- origin --set-upstream", "push -- origin --receive-pack=true", "ls-remote -- origin --upload-pack=true",
		"pull -- --all", "pull -- origin -q",
	} {
		if _, err := Check(strings.Fields(args)); err == nil {
			t.Errorf("git %s is allowed", args)
		}
	}
	for _, args := range []string{"pull -- origin main", "fetch origin -- main feature/a-b", "push -- origin HEAD:refs/heads/x-y"} {
		if _, err := Check(strings.Fields(args)); err != nil {
			t.Errorf("git %s: %v", args, err)
		}
	}
}
