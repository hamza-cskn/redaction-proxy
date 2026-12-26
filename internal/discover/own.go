package discover

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// nameIn are the files at a project's top that say its name, and where.
var nameIn = map[string]*regexp.Regexp{
	"go.mod":              regexp.MustCompile(`(?m)^module[ \t]+"?([^\s"]+?)(?:/v[0-9]+)?"?[ \t\r]*(?://.*)?$`),
	"Cargo.toml":          regexp.MustCompile(`(?m)^\[package\][^\[]*?^name[ \t]*=[ \t]*["']([^"']+)`),
	"pyproject.toml":      regexp.MustCompile(`(?m)^\[(?:project|tool\.poetry)\][^\[]*?^name[ \t]*=[ \t]*["']([^"']+)`),
	"mix.exs":             regexp.MustCompile(`\bapp:[ \t]*:([a-z0-9_]+)`),
	"settings.gradle":     regexp.MustCompile(`(?m)^rootProject\.name[ \t]*=[ \t]*["']([^"']+)`),
	"settings.gradle.kts": regexp.MustCompile(`(?m)^rootProject\.name[ \t]*=[ \t]*["']([^"']+)`),
}

// maxManifest is how much of such a file is read.
const maxManifest = 1 << 20

// OwnNames returns what the project in root calls itself: the folder's name and the ones
// that the files of its package manager give it. They are the text of a project, and
// detect.NewOwnNames says which of them count.
func OwnNames(root string) []string {
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	names := []string{filepath.Base(root)}
	entries, _ := os.ReadDir(root)
	for _, d := range entries {
		file := d.Name()
		if ext := path.Ext(file); ext == ".csproj" || ext == ".sln" || ext == ".slnx" {
			names = append(names, strings.TrimSuffix(file, ext))
			continue
		}
		re, js := nameIn[file], file == "package.json" || file == "composer.json"
		if fi, err := d.Info(); re == nil && !js || err != nil || !fi.Mode().IsRegular() || fi.Size() > maxManifest {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			continue
		}
		var manifest struct{ Name string }
		if js && json.Unmarshal(b, &manifest) == nil {
			names = append(names, path.Base(manifest.Name))
		} else if re != nil {
			if m := re.FindSubmatch(b); m != nil {
				names = append(names, path.Base(string(m[1])))
			}
		}
	}
	return names
}
