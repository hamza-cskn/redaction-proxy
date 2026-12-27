package launch

import (
	"bytes"
	"context"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/scrub"
)

// IgnoredFile is a settings file of the workspace that git ignores and that is
// there: the user made it, from a template mostly, and the program reads it.
// The sandbox doesn't get what git ignores, so the launcher offers such a file
// to the user (setup.go) and gives none by itself.
type IgnoredFile struct {
	Path string // from the workspace's root, with slashes
	// By is the tracked file that points to it: the template it was made
	// from, or the .gitignore that names it.
	By       string
	Template bool
}

const (
	// maxSettingsFile is how long a settings file is at most. A longer one is
	// data.
	maxSettingsFile = 256 << 10
	// maxIgnored is how many such files are looked at, and maxOffered how many
	// are found: a workspace made to have thousands is no use.
	maxIgnored = 2000
	maxOffered = 64
)

var (
	// templateOfRE takes the word out of a template's name that says so:
	// app.example.ini, configuration_example.py, config.yml.sample,
	// settings.json.dist.
	templateOfRE = regexp.MustCompile(`(?i)[._-](?:example|sample|template|dist|tmpl)(\.[a-z0-9]+)?$`)
	// settingsExtRE and settingsNameRE are what a file that a .gitignore names
	// has to look like: of what people ignore by name, most is what a tool
	// wrote (coverage.xml, dmypy.json), and that is nobody's settings.
	settingsExtRE  = regexp.MustCompile(`(?i)\.(?:conf|cfg|ini|properties|toml|ya?ml|json|xml|txt|py|ts|js|mjs|cjs|rb|php)$`)
	settingsNameRE = regexp.MustCompile(`(?i)conf|setting|secret|credential|key|local|env|param|database|\.(?:ini|properties|toml)$`)
	// sourceExtRE are settings written as code (SourceFile).
	sourceExtRE = regexp.MustCompile(`(?i)\.(?:py|ts|tsx|js|jsx|mjs|cjs|rb|php|go|java|kt|cs|rs|exs?)$`)
)

// SourceFile reports whether a settings file is code by its name. Read by the
// rules for secret files, code turns into markers and no longer runs.
func SourceFile(p string) bool { return sourceExtRE.MatchString(p) }

// hostGit runs git in the workspace for what it tracks and ignores. As the
// proxy's does (fsproj), it reads no settings of the user's and runs no
// program that the repository's own settings name.
func hostGit(ctx context.Context, workspace string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", workspace, "-c", "safe.directory=" + workspace,
		"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.quotePath=false"}, args...)...)
	cmd.Env = []string{"HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH")}
	cmd.Stdin = bytes.NewReader(stdin)
	return cmd.Output()
}

// ignoredSettings returns the settings files of the workspace that git
// ignores: those that a tracked template stands beside, and those that a
// tracked .gitignore names by a line without a pattern, if their names read as
// settings. A workspace without git has none: all of its files are the
// sandbox's already.
func ignoredSettings(ctx context.Context, workspace string) []IgnoredFile {
	if fi, err := os.Lstat(filepath.Join(workspace, ".git")); err != nil || !fi.IsDir() {
		return nil
	}
	out, err := hostGit(ctx, workspace, nil, "ls-files", "-z", "--cached")
	if err != nil {
		return nil
	}
	tracked := map[string]bool{}
	var found []IgnoredFile
	seen := map[string]bool{}
	add := func(f IgnoredFile) {
		if !seen[f.Path] && len(found) < maxOffered && settingsText(workspace, f.Path) {
			seen[f.Path] = true
			found = append(found, f)
		}
	}
	// Beside a template: its name without the word that says so.
	template := map[string]string{}
	for f := range strings.SplitSeq(string(out), "\x00") {
		tracked[f] = true
		dir, base := path.Split(f)
		if own := templateOfRE.ReplaceAllString(base, "$1"); own != base && own != "" && !strings.HasPrefix(own, ".") {
			if _, has := template[dir+own]; !has {
				template[dir+own] = f
			}
		}
	}
	var there []string
	for _, f := range slices.Sorted(maps.Keys(template)) {
		if _, err := os.Lstat(filepath.Join(workspace, filepath.FromSlash(f))); err == nil && !tracked[f] && len(there) < maxIgnored {
			there = append(there, f)
		}
	}
	by := ignoredBy(ctx, workspace, there)
	for _, f := range there {
		if _, ok := by[f]; ok {
			add(IgnoredFile{Path: f, By: template[f], Template: true})
		}
	}
	// Named by a .gitignore. A folder that is ignored whole is one line here,
	// and nothing in it is looked at.
	out, err = hostGit(ctx, workspace, nil, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
	if err != nil {
		return found
	}
	var named []string
	for f := range strings.SplitSeq(string(out), "\x00") {
		if f != "" && !strings.HasSuffix(f, "/") && settingsExtRE.MatchString(f) && settingsNameRE.MatchString(path.Base(f)) && len(named) < maxIgnored {
			named = append(named, f)
		}
	}
	by = ignoredBy(ctx, workspace, named)
	for _, f := range named {
		if rule, ok := by[f]; ok && tracked[rule.file] && !strings.ContainsAny(rule.pattern, "*?[!") && !strings.HasSuffix(rule.pattern, "/") {
			add(IgnoredFile{Path: f, By: rule.file})
		}
	}
	slices.SortFunc(found, func(a, b IgnoredFile) int { return strings.Compare(a.Path, b.Path) })
	return found
}

// ignoreRule is the line that makes git ignore a file, and the file it is in.
type ignoreRule struct{ file, pattern string }

// ignoredBy returns, of files, those that git ignores, each with the rule that
// does it.
func ignoredBy(ctx context.Context, workspace string, files []string) map[string]ignoreRule {
	by := map[string]ignoreRule{}
	if len(files) == 0 {
		return by
	}
	// source NUL line NUL pattern NUL path NUL, for each file that is ignored.
	out, _ := hostGit(ctx, workspace, []byte(strings.Join(files, "\x00")+"\x00"), "check-ignore", "-v", "-z", "--stdin")
	v := strings.Split(string(out), "\x00")
	for i := 0; i+3 < len(v); i += 4 {
		by[v[i+3]] = ignoreRule{file: filepath.ToSlash(v[i]), pattern: v[i+2]}
	}
	return by
}

// settingsText reports whether f is a file that the sandbox can get as
// settings: a regular file in the workspace, behind no link, text, not long,
// and not one that the sandbox has already as a secret file.
func settingsText(workspace, f string) bool {
	if scrub.SecretFile(f) || f != path.Clean(f) || path.IsAbs(f) || f == ".." || strings.HasPrefix(f, "../") {
		return false
	}
	r, err := os.OpenRoot(workspace)
	if err != nil {
		return false
	}
	defer r.Close()
	// Every folder on the way is one of the workspace's: a link leads out.
	for dir := path.Dir(f); dir != "."; dir = path.Dir(dir) {
		if fi, err := r.Lstat(dir); err != nil || !fi.IsDir() {
			return false
		}
	}
	fi, err := r.Lstat(f)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSettingsFile || fi.Size() == 0 {
		return false
	}
	b, err := r.ReadFile(f)
	return err == nil && utf8.Valid(b) && bytes.IndexByte(b, 0) < 0
}
