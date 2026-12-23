package gitexec

import (
	"context"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
	"redactproxy/internal/store"
)

// What git prints of a file is read as that file's: its path says whether it is a
// secret one, and in which places a word is hidden that the sandbox moved. But
// what git calls it isn't always its path in the repository:
//
//	git diff HEAD~1:conf HEAD:conf     says compose.yml of conf/compose.yml
//	git show 1a2b3c4:compose.yml       too, if that is the hash of conf
//	git diff 1a2b3c4 notes.txt         says notes.txt of both
//	git show, of a merge; git diff, in a conflict
//	                                   say the new name of a file with two
//
// The sandbox picks the command, and it can make a file of each such name. So a
// name that nothing vouches for only adds to what is hidden.

// naming says of which files the names are that git prints.
type naming struct {
	sides   [2]side // of a patch: that of the old versions, and that of the new one
	lost    bool    // the names are from a directory that nothing says
	renamed bool    // a file can have had another name
}

type side struct {
	dir     string // of the repository, from which the names are
	unnamed bool   // the name is none, or another file's
}

// path is where the repository has the file that a patch calls name, on the side n.
func (o naming) path(n int, name string) string {
	if name == "" || n >= len(o.sides) {
		return name
	}
	return path.Join(o.sides[n].dir, name)
}

// stage begins the name of a file in a conflict, by the side that it is from; git
// diff has them as options.
var (
	stage    = regexp.MustCompile(`^(:[0-3]):`)
	ofAStage = regexp.MustCompile(`^-[1-3]$`)
)

// inTree takes apart what names a file or a directory by the commit that has it,
// or by the index: "HEAD~1:conf", ":a.txt", ":2:a.txt". rev is a commit, or else
// the hash or the tag of a directory. in is false for another name, which is rev.
func inTree(name string) (rev, file string, in bool) {
	if m := stage.FindString(name); m != "" {
		return m[:2], name[len(m):], true
	}
	depth := 0 // "HEAD@{10:30}:conf"
	for i := range len(name) {
		switch c := name[i]; {
		case c == '{':
			depth++
		case c == '}' && depth > 0:
			depth--
		case c == ':' && depth == 0:
			return name[:i], name[i+1:], true
		}
	}
	return name, "", false
}

// ends are the names in an argument of a diff's: "a..b" has two, "^a" one.
func ends(arg string) []string {
	arg = strings.TrimPrefix(arg, "^")
	if a, b, ok := strings.Cut(arg, ".."); ok {
		return []string{arg, cmp(a, "HEAD"), cmp(strings.TrimPrefix(b, "."), "HEAD")}
	}
	return []string{arg}
}

// objects notes in o what a diff or a show is asked for by another name than a
// commit's, and what git calls the files then.
func (s *Server) objects(ctx context.Context, dir string, req Request, o *output) {
	type object struct {
		file    string
		in      bool // file is where it is
		indexed bool
	}
	var all []object
	var ask strings.Builder
	turned := false // the first one can be the new version
	for _, a := range req.Args[1:] {
		if a == "--" {
			break
		} else if !slices.Contains(req.Paths, a) {
			o.from.renamed = o.from.renamed || req.Args[0] == "diff" && ofAStage.MatchString(a)
			continue
		}
		turned = turned || strings.HasPrefix(a, "^")
		for _, name := range ends(a) {
			rev, file, in := inTree(name)
			if strings.HasPrefix(file, "./") {
				file = s.inRepo(dir, file)
			}
			if strings.HasPrefix(rev, ":") && rev != ":0" {
				o.from.renamed = true
			}
			all = append(all, object{file, in, in && (rev == "" || rev[0] == ':')})
			rev = strings.TrimSuffix(rev, "^{tree}")
			if !in {
				name = rev + "^{}"
			}
			// What it is, and whether the path is from the root.
			ask.WriteString(name + "\n" + rev + "^{commit}\n")
		}
	}
	if len(all) == 0 {
		return
	}
	cmd := s.command(ctx, dir, []string{"cat-file", "--batch-check=%(objecttype)"})
	cmd.Stdin = strings.NewReader(ask.String())
	out, err := cmd.Output()
	types := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if err != nil || len(types) != 2*len(all) { // a name with a line break
		o.unnamed, o.from.lost = true, true
		return
	}
	var trees []string
	var blobs []side
	for i, x := range all {
		switch kind, root := types[2*i], x.indexed || types[2*i+1] == "commit"; kind {
		case "blob":
			o.unnamed = o.unnamed || !x.in
			o.from.lost = o.from.lost || x.in && !root
			blobs = append(blobs, side{unnamed: !x.in})
		case "commit", "tree":
			o.from.lost = o.from.lost || !root
			trees = append(trees, path.Clean(x.file))
		}
	}
	if req.Args[0] != "diff" {
		return // a commit's patch, or a list of names
	}
	copy(o.from.sides[:], blobs)
	switch one := len(slices.Compact(slices.Clone(trees))) == 1; {
	case len(trees) == 1:
		o.from.sides[0].dir = trees[0] // the other one is the working tree, or the index
	case one || len(trees) == 2 && !turned:
		o.from.sides = [2]side{{dir: trees[0]}, {dir: trees[1]}}
	case len(trees) > 0:
		o.from.lost = true
	}
}

// inRepo is a file of a command's, which names it from dir, where it runs, as the
// repository has it.
func (s *Server) inRepo(dir, file string) string {
	root := s.repoOf(dir)
	if real, err := filepath.EvalSymlinks(root); err == nil { // as dir is
		root = real
	}
	rel, _ := filepath.Rel(root, filepath.Join(dir, filepath.FromSlash(file)))
	return filepath.ToSlash(rel)
}

// refs are the names by which the store can have the places in a file that git
// calls so: that one's, and store.LostFile, whether the workspace has such a file
// or not. It can be the sandbox's own.
func (s *Server) refs(file string) []string {
	if s.cfg.Ref != nil {
		file = s.cfg.Ref(file)
	}
	return []string{file, store.LostFile}
}

// secret reports whether the file name of the repository is read by the stricter
// rules.
func (g *gitLines) secret(name string) bool {
	return name != "" && (g.s.secretFile(path.Join(g.repo, name)) || g.from.lost && scrub.SecretSomewhere(name))
}

// refs are Server.refs of v, and "" if it can be another file's: that one can
// hold the word.
func (g *gitLines) refs(v *version) []string {
	if v.name == "" {
		return []string{""}
	}
	refs := g.s.refs(v.name)
	if g.from.lost || g.from.renamed {
		refs = append(refs, "")
	}
	return refs
}

// linesOf are the lines that the sandbox has in a file of the workspace.
func (g *gitLines) linesOf(file string) map[string]bool {
	lines, ok := g.has[file]
	if !ok {
		lines = map[string]bool{}
		for l := range strings.Lines(g.s.cfg.Reads(file)) {
			lines[strings.TrimRight(l, "\r\n")] = true
		}
		if g.has == nil {
			g.has = map[string]map[string]bool{}
		}
		g.has[file] = lines
	}
	return lines
}

// moved returns what is hidden in the shown parts of text, v's, by the place where
// the sandbox put it.
//
// A line that the sandbox reads in clear in the file of that name, as it has it
// now, stays so but for what is hidden in that one: "- admin" is in many a file.
func (g *gitLines) moved(v *version, text string, shown [][2]int) ([][]detect.Cut, error) {
	refs := g.refs(v)
	cuts, err := g.s.engine.MovedShown(text, shown, v.apart, refs...)
	if err != nil || len(cuts) == 0 || v.name == "" || g.from.lost || g.s.cfg.Reads == nil {
		return [][]detect.Cut{cuts}, err
	}
	var open [][2]int
	lines := g.linesOf(v.name)
	cuts = slices.DeleteFunc(cuts, func(c detect.Cut) bool {
		from := strings.LastIndexByte(text[:c.Start], '\n') + 1
		line, _, _ := strings.Cut(text[from:], "\n")
		if line = strings.TrimRight(line, "\r"); !lines[line] {
			return false
		}
		open = append(open, [2]int{from, from + len(line)})
		return true
	})
	if len(open) == 0 {
		return [][]detect.Cut{cuts}, nil
	}
	own, err := g.s.engine.MovedShown(text, joined(open), v.apart, refs[0])
	return [][]detect.Cut{cuts, own}, err
}
