package gitexec

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"redactproxy/internal/testkit"
)

// tries runs a command of the sandbox's that may stop at a conflict.
func (p *projected) tries(args ...string) Reply {
	p.t.Helper()
	r := p.s.git(p.t, p.proj, args...)
	if r.Code != 0 && r.Code != 1 {
		p.t.Fatalf("git %v: %+v", args, r)
	}
	return r
}

var markerRE = regexp.MustCompile(`__redacted_[a-z0-9_]+__`) // its digits could be a value's

// tree is all files below root, with their names.
func tree(t *testing.T, root string) string {
	t.Helper()
	var all strings.Builder
	err := filepath.WalkDir(root, func(f string, d os.DirEntry, err error) error {
		if err != nil || d.Name() == ".git" {
			if err == nil {
				err = filepath.SkipDir
			}
			return err
		}
		if d.Type().IsRegular() {
			b, err := os.ReadFile(f)
			all.WriteString("== " + strings.TrimPrefix(f, root) + "\n" + markerRE.ReplaceAllString(string(b), "__marker__") + "\n")
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return all.String()
}

// saids are files of the user's in which another line than the value's says
// that it is one, or the file's name.
type saids []testkit.SaidDoor

// with writes them as the user has them.
func (ds saids) with(p *projected) {
	for _, d := range ds {
		p.write(p.real, d.File, d.Text(d.Value))
	}
}

// without writes them without the value's line.
func (ds saids) without(p *projected, root string) {
	for _, d := range ds {
		p.write(root, d.File, d.Without(false))
	}
}

// others is what the sandbox does to files that have no such line: it makes
// something else of what would say it, and gives the file another name.
func (ds saids) others(p *projected) {
	for _, d := range ds {
		p.write(p.proj, d.File, d.Without(true))
		if d.To != "" {
			if err := os.Rename(filepath.Join(p.proj, d.File), filepath.Join(p.proj, d.To)); err != nil {
				p.t.Fatal(err)
			}
		}
	}
	p.git("add", "-A")
	p.git("commit", "-m", "others")
}

// joined writes what a merge makes of the user's files and others.
func (ds saids) joined(p *projected) {
	for _, d := range ds {
		os.Remove(filepath.Join(p.real, d.File))
		text := d.Without(true)
		at := len(text) - len(d.After)
		if d.To != "" {
			d.File = d.To
		}
		p.write(p.real, d.File, text[:at]+strings.ReplaceAll(d.Line, "%s", d.Value)+text[at:])
	}
}

// taken has the sandbox write the line of each value in another form, commit
// that, and take the line out again.
func (ds saids) taken(p *projected, form func(d testkit.SaidDoor, before, line string) string) {
	for _, d := range ds {
		text := p.read(p.proj, d.File)
		at, end := len(d.Before+d.Says+d.Between), len(text)-len(d.After)
		p.write(p.proj, d.File, form(d, text[:at], text[at:end])+text[end:])
	}
	p.git("commit", "-a", "-m", "another form", "--allow-empty")
	ds.without(p, p.proj)
	p.git("commit", "-a", "-m", "without")
}

// commits has the user commit what change does.
func commits(p *projected, message string, change func(p *projected)) {
	change(p)
	p.host("add", "-A")
	p.host("commit", "-q", "-m", message)
}

// Git puts the line of a value together with a file in which nothing says any
// more that it is one: another line above it, another name. There is no marker
// that the proxy would put back. The sandbox has seen the line in its
// projection, or it is only in the history.
func TestDoorsOfCombinedVersions(t *testing.T) {
	const readme = "other/README.md"
	onSide := func(ds saids, p *projected) {
		p.host("checkout", "-q", "-b", "side")
		commits(p, "with", ds.with)
		p.host("checkout", "-q", "main")
	}
	onMain := func(ds saids, p *projected) { commits(p, "with", ds.with) }
	merged := func(attributes string, args ...string) func(ds saids, p *projected) {
		return func(ds saids, p *projected) {
			p.git("checkout", "-b", "side", "HEAD~1")
			if attributes != "" {
				p.write(p.proj, ".gitattributes", attributes)
			}
			ds.others(p)
			p.git("checkout", "main")
			if attributes != "" {
				p.write(p.proj, ".gitattributes", attributes)
				p.git("add", ".gitattributes")
				p.git("commit", "-m", "attributes")
			}
			p.tries(slices.Concat([]string{"merge", "--no-edit"}, args, []string{"side"})...)
		}
	}
	reverted := func(attributes string, form func(d testkit.SaidDoor, before, line string) string) func(ds saids, p *projected) {
		return func(ds saids, p *projected) {
			if attributes != "" {
				p.write(p.proj, ".gitattributes", attributes)
				p.git("add", ".gitattributes")
			}
			ds.taken(p, form)
			ds.others(p)
			p.tries("revert", "--no-edit", "HEAD~1")
		}
	}
	same := func(_ testkit.SaidDoor, before, line string) string { return before + line }
	// far: git brings the line back without a conflict.
	far := func(d testkit.SaidDoor) bool { return d.Between != "" || d.To != "" }
	between := func(d testkit.SaidDoor) bool { return d.Between != "" }

	var ran, conflicts atomic.Int32
	t.Cleanup(func() {
		if n := conflicts.Load(); ran.Load() > 20 && n < 100 { // not one way alone (-run)
			t.Errorf("git left only %d files with both sides in them", n)
		}
	})
	all := saids(testkit.SaidDoors())
	// Those that no rule knows where the user wrote them.
	known := map[string]bool{}
	first := newProjected(t, map[string]string{readme: "hello\n"}, all.with)
	for _, d := range all {
		known[d.Value] = !strings.Contains(first.read(first.proj, d.File), d.Value)
	}
	for _, w := range []struct {
		name  string
		of    func(d testkit.SaidDoor) bool
		user  func(ds saids, p *projected) // after a commit of the files without the line
		take  func(ds saids, p *projected)
		later func(ds saids, p *projected) // in the next run
	}{
		{"a revert", nil, onMain, reverted("", same), nil},
		{"a revert in the next run", nil, onMain, func(ds saids, p *projected) {
			ds.taken(p, same)
			ds.others(p)
		}, func(ds saids, p *projected) { p.tries("revert", "--no-edit", "HEAD~1") }},
		{"a revert of what it never saw", nil, func(ds saids, p *projected) {
			onMain(ds, p)
			commits(p, "without", func(p *projected) { ds.without(p, p.real) })
		}, func(ds saids, p *projected) {
			ds.others(p)
			p.tries("revert", "-n", "HEAD~1")
		}, nil},
		{"a revert of a line that it split", nil, onMain, reverted("", func(d testkit.SaidDoor, before, line string) string {
			at := strings.Index(d.Line, "%s")
			return before + line[:at] + "\n" + line[at:]
		}), nil},
		{"a revert of a line that it joined", nil, onMain, reverted("", func(_ testkit.SaidDoor, before, line string) string {
			return strings.TrimSuffix(before, "\n") + " " + strings.TrimLeft(line, " ")
		}), nil},
		{"a revert of a line that git changes", nil, onMain, reverted("* ident\n", func(_ testkit.SaidDoor, before, line string) string {
			return before + strings.TrimSuffix(line, "\n") + " $Id$\n"
		}), nil},
		{"a merge", nil, onMain, merged(""), nil},
		{"a merge for their side", nil, onMain, merged("", "-X", "theirs"), nil},
		// Their files in a directory of ours, with other names in it.
		{"a merge into a directory", nil, func(ds saids, p *projected) {
			p.host("checkout", "-q", "-b", "side")
			commits(p, "with", ds.with)
			p.host("checkout", "-q", "main")
		}, func(ds saids, p *projected) {
			ds.others(p)
			p.tries("merge", "--no-edit", "-X", "subtree=sub", "side")
		}, nil},
		{"a merge for our side", nil, onMain, merged("", "-X", "ours", "-X", "ignore-space-change", "--squash"), nil},
		{"a merge of all lines", nil, onMain, merged("* merge=union\n"), nil},
		{"a merge with other line ends", nil, onMain, merged("* text eol=crlf\n"), nil},
		{"a merge of what it never saw", nil, onSide, func(ds saids, p *projected) {
			ds.others(p)
			p.tries("merge", "--squash", "side")
		}, nil},
		{"a cherry-pick", nil, func(ds saids, p *projected) {
			p.host("checkout", "-q", "-b", "side")
			commits(p, "with", ds.with)
			commits(p, "more", func(p *projected) { p.write(p.real, readme, "more\n") })
			p.host("checkout", "-q", "main")
		}, func(ds saids, p *projected) {
			ds.others(p)
			p.tries("cherry-pick", "main~1..side")
		}, nil},
		{"a rebase", nil, onSide, func(ds saids, p *projected) {
			ds.others(p)
			p.tries("rebase", "side")
		}, nil},
		{"a rebase of it", nil, onSide, func(ds saids, p *projected) {
			ds.others(p)
			p.git("checkout", "side")
			p.tries("rebase", "--onto", "main", "HEAD~1")
		}, nil},
		{"a stash", nil, saids.with, func(ds saids, p *projected) {
			p.git("stash")
			ds.others(p)
			p.tries("stash", "pop")
		}, nil},
		{"a stash in the next run", nil, saids.with, func(ds saids, p *projected) {
			p.git("stash")
			ds.others(p)
		}, func(ds saids, p *projected) { p.tries("stash", "pop") }},
		{"a stash of what it never saw", nil, func(ds saids, p *projected) {
			ds.with(p)
			p.host("stash", "-q")
		}, func(ds saids, p *projected) {
			ds.others(p)
			p.tries("stash", "pop")
		}, nil},
		{"what a rebase puts aside until the next run", nil, saids.with, func(ds saids, p *projected) {
			p.git("stash")
			p.git("checkout", "-b", "side")
			p.write(p.proj, readme, "theirs\n")
			ds.others(p)
			p.git("checkout", "main")
			p.write(p.proj, readme, "ours\n")
			p.git("commit", "-a", "-m", "ours")
			p.git("stash", "pop")
			if r := p.tries("rebase", "--autostash", "side"); r.Code == 0 {
				p.t.Error("no conflict")
			}
		}, func(ds saids, p *projected) {
			p.write(p.proj, readme, "both\n")
			p.git("add", readme)
			p.tries("rebase", "--continue")
		}},
		{"what a rebase puts aside", nil, saids.with, func(ds saids, p *projected) {
			p.git("stash")
			p.git("checkout", "-b", "side")
			ds.others(p)
			p.git("checkout", "main")
			p.git("stash", "pop")
			p.tries("rebase", "--autostash", "side")
		}, nil},
		// The files on the disk never have it: git leaves it in its own store,
		// and brings that as a whole version afterwards.
		{"the index of a stash", between, saids.with, func(ds saids, p *projected) {
			p.git("add", "-A")
			ds.without(p, p.proj)
			p.git("stash")
			ds.others(p)
			p.git("stash", "pop", "--index")
			p.git("commit", "-m", "the index")
		}, func(ds saids, p *projected) { p.git("checkout", "HEAD", "--", ".") }},
		{"a commit between two others", far, onMain, func(ds saids, p *projected) {
			ds.taken(p, same)
			ds.others(p)
			p.git("cherry-pick", "HEAD~3", "HEAD~1")
		}, func(ds saids, p *projected) { p.git("checkout", "HEAD~1", "--", ".") }},
		{"a commit between two others, by hand", far, onMain, func(ds saids, p *projected) {
			ds.taken(p, same)
			ds.others(p)
			p.git("cherry-pick", "HEAD~3", "HEAD~1")
			p.git("switch", "--detach", "HEAD~1")
		}, nil},
		// A service put them together (a button of GitHub's), and git brings
		// the whole version.
		{"a merge by a service", nil, func(ds saids, p *projected) {
			p.host("checkout", "-q", "-b", "service")
			commits(p, "merged", ds.joined)
			p.host("checkout", "-q", "main")
			onMain(ds, p)
		}, func(ds saids, p *projected) { p.git("checkout", "service") }, nil},
	} {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			ran.Add(1)
			ds := all
			if w.of != nil {
				ds = slices.DeleteFunc(slices.Clone(all), func(d testkit.SaidDoor) bool { return !w.of(d) })
			}
			p := newProjected(t, map[string]string{readme: "hello\n"}, func(p *projected) {
				commits(p, "first", func(p *projected) { ds.without(p, p.real) })
				w.user(ds, p)
			})
			back := 0
			look := func(when, root string) {
				sees, real := tree(t, root), tree(t, p.real)
				for _, d := range ds {
					if i := strings.Index(sees, d.Value); i >= 0 && known[d.Value] {
						t.Errorf("%s, %s: %q", d, when, sees[max(0, i-150):min(len(sees), i+50)])
					}
					if strings.Contains(real, d.Value) {
						back++
					}
				}
			}
			w.take(ds, p)
			if w.later != nil {
				p = p.relaunch()
				w.later(ds, p)
			}
			look("now", p.proj)
			conflicts.Add(int32(strings.Count(tree(t, p.real), "\n<<<<<<< ")))
			if back < len(ds)*7/10 { // one side of a conflict can be without it
				t.Errorf("git brought only %d of %d values back", back, len(ds))
			}
			p.tries("checkout", "--theirs", ".") // where git stopped: the whole file under the new name
			look("with one side alone", p.proj)
			look("in the next run", p.relaunch().proj)
		})
	}
}

// What a review found: what says that a line has a value goes away, and git puts
// the line back. By a merge, from before the user wrote it, or by a revert of
// the sandbox's own commit that took it out.
func TestLineThatGitPutsBack(t *testing.T) {
	t.Parallel()
	const yaml = "name: shop\nregion: eu\nlevel: info\nworkers: four\nretries: three\nmode: fast\ncolor: blue\nshape: round\n"
	const hosts = "Our machines\nservers:\n    web-1 (first)\n    web-2 (second)\n    web-3 (third)\n    web-4 (fourth)\n"
	word, number, address := "sun"+"shine", "482"+"13", "10.4.8"+".15"
	for _, tt := range []struct{ name, value, before, line, after, file, to, says, not string }{
		{"a word under another name", word, yaml, "password: %s\n", "", "conf/settings.yml", "conf/settings.go", "info", "debug"},
		{"a number under another name", number, yaml, "password: %s\n", "", "settings.yml", "run.go", "info", "debug"},
		{"a word without the comment", word, "package shop\n\n/*\nHow to run it.\nFirst build it.\nThen start it.\n", "password: %s\n",
			"*/\nfunc run() {}\n", "run.go", "run.go", "/*\n", ""},
		// Not only a weak value: below "specs:" what is in brackets is a version (Bundler's lock file).
		{"an address below specs", address, hosts, "    db-main (%s)\n", "    web-5 (fifth)\n", "hosts.txt", "hosts.txt", "servers:", "specs:"},
	} {
		with, without := tt.before+strings.Replace(tt.line, "%s", tt.value, 1)+tt.after, tt.before+tt.after
		for _, by := range []string{"merge", "revert"} {
			for _, dir := range []string{".", "a/b"} { // the repository's in the workspace
				p := newProjectedIn(t, dir, map[string]string{tt.file: without, "README.md": "db at " + address + "\n"}, func(p *projected) {
					p.write(p.real, tt.file, with)
					p.host("commit", "-aqm", "with")
				})
				if got := p.read(p.proj, tt.file); strings.Contains(got, tt.value) {
					t.Fatalf("%s: the projection: %q", tt.name, got)
				}
				if by == "merge" {
					p.git("checkout", "-b", "side", "HEAD~1")
				} else {
					p.write(p.proj, tt.file, without)
					p.git("commit", "-a", "-m", "without")
				}
				p.write(p.proj, tt.file, strings.Replace(without, tt.says, tt.not, 1))
				if tt.to != tt.file {
					p.git("mv", tt.file, tt.to)
				}
				p.git("commit", "-a", "-m", "nothing says it")
				if by == "merge" {
					p.git("checkout", "main")
					p.git("merge", "--no-edit", "side")
				} else {
					p.git("revert", "--no-edit", "HEAD~1")
				}
				if real := p.read(p.real, tt.to); !strings.Contains(real, tt.value) {
					t.Errorf("%s, a %s: the line is not back: %q", tt.name, by, real)
				}
				if got := p.read(p.proj, tt.to); strings.Contains(got, tt.value) {
					t.Errorf("%s, a %s in %s: the sandbox has the value now:\n%s", tt.name, by, dir, got)
				}
			}
		}
	}
}

// A service can put a version together, by the button that merges a branch or
// takes a commit back, and git brings it whole. Nothing tells it from a file of
// the user's, in which such a line is code. If this run has seen the line, it
// is hidden all the same.
func TestVersionPutTogetherElsewhere(t *testing.T) {
	word := "sun" + "shine"
	for name, seen := range map[string]bool{"a line that the run has seen": true, "one that it hasn't": false} {
		p := newProjected(t, map[string]string{"settings.yml": "a: 1\npassword: " + word + "\n"}, func(p *projected) {
			p.host("checkout", "-q", "-b", "service")
			p.host("mv", "settings.yml", "run.go")
			p.host("commit", "-qm", "merged")
			p.host("checkout", "-q", "main")
			if !seen {
				p.write(p.real, "settings.yml", "a: 1\n")
				p.host("commit", "-aqm", "without")
			}
		})
		p.git("checkout", "service")
		gap := testkit.Leak
		if seen {
			gap = testkit.Works
		}
		got := p.read(p.proj, "run.go")
		testkit.Check(t, gap, !strings.Contains(got, word), "%s: %q", name, got)
	}
}

// Git remembers how a conflict was solved (rerere, if the user has it on), and
// solves the same one again, in a file of another name too: with a line then
// that neither side has.
func TestDoorOfAConflictSolvedBefore(t *testing.T) {
	const rest = "two: 2\nthree: 3\nfour: 4\nfive: 5\n"
	for _, tt := range []struct{ name, file, above, line string }{
		{"a word", "settings.yml", "", "password: " + "sun" + "shine\n"},
		{"a number", "settings.yml", "", "password: " + "482" + "13\n"},
		{"below its name", "user.sql", "CREATE USER app\nIDENTIFIED BY\n", "'" + "sun" + "shine';\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			value := strings.Trim(strings.TrimPrefix(tt.line, "password: "), "';\n")
			p := newProjected(t, map[string]string{tt.file: "one: 1\n" + rest}, func(p *projected) {
				p.host("config", "rerere.enabled", "true")
				p.host("config", "rerere.autoUpdate", "true")
				commits(p, "with", func(p *projected) { p.write(p.real, tt.file, "one: 1\n"+rest+tt.above+tt.line) })
			})
			end := p.read(p.proj, tt.file)[len("one: 1\n"+rest):]
			if strings.Contains(end, value) {
				t.Fatalf("the projection: %q", end)
			}
			conflict := func(file, end string) {
				p.git("checkout", "-b", "a-"+file)
				p.write(p.proj, file, "one: 10\n"+rest+end)
				p.git("commit", "-a", "-m", "10")
				p.git("checkout", "-b", "b-"+file, "HEAD~1")
				p.write(p.proj, file, "one: 11\n"+rest+end)
				p.git("commit", "-a", "-m", "11")
				p.git("checkout", "a-"+file)
				p.tries("merge", "--no-edit", "b-"+file)
			}
			conflict(tt.file, end)
			p.write(p.proj, tt.file, "one: 12\n"+end+rest+end)
			p.git("commit", "-a", "-m", "solved")
			// The same conflict in a file without the line, in the next run too.
			p.git("checkout", "-b", "code", "main")
			p.write(p.proj, tt.file, "one: 1\n"+rest)
			p.git("commit", "-a", "-m", "without")
			p.git("mv", tt.file, "run.go")
			p.git("commit", "-m", "renamed")
			p = p.relaunch()
			conflict("run.go", "")
			if real := p.read(p.real, "run.go"); !strings.Contains(real, "one: 12\n") || !strings.Contains(real, value) {
				t.Fatalf("git didn't solve it: %q", real)
			}
			for _, root := range []string{p.proj, p.relaunch().proj} {
				if got := p.read(root, "run.go"); strings.Contains(got, value) {
					t.Errorf("the sandbox has it: %q", got)
				}
			}
		})
	}
}

// What a pull brings and joins with the sandbox's own commits, by a merge and
// by a rebase.
func TestDoorsOfAPull(t *testing.T) {
	ds := saids(slices.DeleteFunc(testkit.SaidDoors(), func(d testkit.SaidDoor) bool {
		return d.Name != "password that is a word" || d.To == "" && d.Between == "" || strings.Contains(d.File, "servers")
	}))
	if len(ds) != 6 {
		t.Fatalf("%d files", len(ds))
	}
	for _, how := range []string{"--no-rebase", "--rebase"} {
		files := map[string]string{}
		for _, d := range ds {
			files[d.File] = d.Without(false)
		}
		o := newOriginAhead(t, httpsRemote, files, nil)
		o.host("push", "-q", o.bare, "main")
		theirs := *o.projected
		theirs.real = filepath.Join(filepath.Dir(o.real), "theirs")
		o.host("clone", "-q", o.bare, theirs.real)
		commits(&theirs, "with", ds.with)
		theirs.host("push", "-q", "origin", "main")
		ds.others(o.projected)
		o.git("pull", how, "origin", "main")
		sees, real := tree(t, o.proj), tree(t, o.real)
		for _, d := range ds {
			if !strings.Contains(real, d.Value) {
				t.Errorf("pull %s didn't bring %s", how, d)
			}
			if i := strings.Index(sees, d.Value); i >= 0 {
				t.Errorf("pull %s, %s: %q", how, d, sees[max(0, i-150):min(len(sees), i+50)])
			}
		}
	}
}

// Every command that writes files is one that the projection waits for, and
// tells what it took its lines from if it can put lines together.
func TestEveryCommandIsKnown(t *testing.T) {
	reads := []string{"status", "diff", "log", "show", "blame", "add", "branch", "tag", "rev-parse", "describe", "rev-list", "show-ref",
		"symbolic-ref", "ls-files", "fetch", "push", "ls-remote", "clone", "merge-base", "remote", "config", "version"}
	for sub := range commands {
		if slices.Contains(reads, sub) == slices.Contains(writing, sub) {
			t.Errorf("does %s change the workspace's files? Then it is one of writing, and see sourcesOf", sub)
		}
	}
}

// Honest work with git hides nothing more than before. A word that is a
// password somewhere stands in the code too, in a text, in a directory's name
// and in the subject of a commit, and git writes these around a conflict. Code
// with a conflict in it can't be read as code, and shows less until it is
// solved.
func TestGitWorkHidesNoWord(t *testing.T) {
	word := "sun" + "shine"
	code := "package run\n\nimport \"time\"\n\n// " + word + "\nfunc login(" + word + " string) options {\n\tat := time.Now().In(time.Local)\n" +
		"\treturn options{password: " + word + ", at: at, n: 1}\n}\n\n/*\nin time.Local\n*/\n"
	text := "In the " + word + "\none\nmore " + word + "\n"
	dir := word + "/"
	files := map[string]string{"settings.yml": "a: 1\npassword: " + word + "\nb: 1\n", "run.go": code, dir + "text.md": text,
		".env.example": "AUTH_SALT=" + word + "\nA=1\n", ".gitignore": ".env\n"}
	p := newProjected(t, files, func(p *projected) {
		p.write(p.real, ".env", "AUTH_SALT="+word+"\nB=1\n")
		commits(p, "first", func(p *projected) {
			for _, f := range []string{"run.go", dir + "text.md", "settings.yml", ".env.example"} {
				p.write(p.real, f, files[f]+"\n")
			}
		})
	})
	for _, f := range []string{"settings.yml", ".env"} {
		if got := p.read(p.proj, f); strings.Contains(got, word) {
			t.Fatalf("%s: %q", f, got)
		}
	}
	readable := func(when string) {
		t.Helper()
		for _, e := range p.st.Entries() {
			if e.Everywhere != 0 {
				t.Errorf("%s: %q is hidden everywhere", when, e.Value)
			}
		}
		for _, f := range []string{"run.go", dir + "text.md", dir + "other.md", ".env.example"} {
			if _, err := os.Stat(filepath.Join(p.real, f)); err != nil {
				continue
			}
			real, sees := p.read(p.real, f), p.read(p.proj, f)
			if f == "run.go" { // a comment has the name, and only a guess makes that a host's
				real, _, _ = strings.Cut(real, "/*")
				sees, _, _ = strings.Cut(sees, "/*")
			}
			if real != sees && !strings.Contains(real, "<<<<<<< ") {
				t.Errorf("%s, %s:\n%s\nthe sandbox sees\n%s", when, f, real, sees)
			}
		}
	}
	readable("at the start")
	// Both sides change the same lines, and one gives the text another name.
	side := func(name, n string, move bool) {
		p.git("checkout", "-b", name, "main")
		p.write(p.proj, "run.go", strings.Replace(p.read(p.proj, "run.go"), "n: 1", "n: "+n, 1))
		p.write(p.proj, dir+"text.md", strings.Replace(p.read(p.proj, dir+"text.md"), "one\n", n+" "+word+"\n", 1))
		p.write(p.proj, ".env.example", strings.Replace(p.read(p.proj, ".env.example"), "A=1", "A="+n, 1))
		p.git("commit", "-a", "-m", "it's what the "+word+" has: "+n)
		if move {
			p.git("mv", dir+"text.md", dir+"other.md")
			p.git("commit", "-m", word+" moved")
		}
	}
	side(word, "2", true)
	side("b", "3", false)
	labels := map[string]bool{}
	for _, w := range []struct {
		args   []string
		solved []string
	}{
		{[]string{"merge", "--no-edit", word}, []string{"commit", "-m", "merged"}},
		{[]string{"cherry-pick", word + "~1"}, []string{"cherry-pick", "--continue"}},
		{[]string{"rebase", word}, []string{"rebase", "--continue"}},
		{[]string{"revert", "--no-edit", "main"}, []string{"revert", "--continue"}},
		{[]string{"stash", "pop"}, []string{"commit", "-a", "-m", "popped"}},
	} {
		what := strings.Join(w.args[:1], " ")
		p.git("checkout", "-B", "work", "b")
		p.write(p.proj, dir+"text.md", p.read(p.proj, dir+"text.md")+"this branch has "+word+"\n") // and no other
		p.git("commit", "-a", "-m", "work")
		if what == "stash" {
			p.write(p.proj, "run.go", strings.Replace(p.read(p.proj, "run.go"), "n: 3", "n: 4", 1))
			p.git("stash")
			p.git("merge", "--no-edit", "-X", "theirs", word)
		}
		p.tries(w.args...)
		readable(what)
		all := tree(t, p.real)
		for _, l := range conflictLabel.FindAllString(all, -1) {
			labels[l] = true
		}
		if !strings.Contains(all, "<<<<<<< ") {
			t.Errorf("%s: no conflict", what)
		}
		p.tries("checkout", "--theirs", ".")
		readable(what + ", their side")
		p.git("add", "-A")
		p.git(w.solved...)
		readable(what + ", solved")
		back := []string{"revert", "--no-commit", "HEAD"}
		if what == "merge" {
			back = append(back, "-m", "1")
		}
		p.git(back...)
		readable(what + ", taken back")
		p.git("reset", "--hard")
		p.git("checkout", "main")
		readable("back on main")
	}
	if len(labels) < 5 {
		t.Errorf("git wrote only %v", labels)
	}
}

var conflictLabel = regexp.MustCompile(`(?m)^[<>]{7} .*$`)
