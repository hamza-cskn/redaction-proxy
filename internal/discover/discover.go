// Package discover finds secret values where their place says what they
// are: dotenv files, .NET settings, Kubernetes Secrets. A value found this
// way can be declared (D-64), so it is matched exactly wherever it shows up
// later, even where nothing around it looks secret (a password in a log
// line, a row of a table).
package discover

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/anycase"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
)

// Finding is one value and where it was found. Value is the secret: print
// Source and Key only.
type Finding struct {
	Source string // a workspace-relative path, or kube:<context>/<namespace>/<name>
	Key    string // the variable, JSON path or data key
	Value  string
}

// maxFile is the longest file that is read, and that the sandbox gets (fsproj's
// MaxFile): it can make a file longer, by a comment, up to that.
const maxFile = 16 << 20

// ErrLong is why a longer one is left out.
var ErrLong = fmt.Errorf("longer than %d MiB", maxFile>>20)

// maxPath is how much is read of the names that lead to a value in JSON: the end. All
// of them are read again for each value, and the sandbox can nest them thousands deep.
const maxPath = 1 << 10

// skipped are directories that hold dependencies and build output, not
// configuration.
var skipped = []string{".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "bin", "obj", "dist", "build", "target", ".next"}

// secretName matches names whose value is a secret.
var secretName = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|pwd|secret|token|api_?key|apikey|private_?key|access_?key|credential|auth|conn(ection)?_?str(ing)?|dsn)`)

// keyName matches names that end in "key": a secret's when the value looks
// random (Laravel's APP_KEY, RAILS_MASTER_KEY), a setting's otherwise
// (SORT_KEY=created_at).
var keyName = regexp.MustCompile(`(?i)key$`)

// Unread is a directory or a configuration file under a root that Search leaves out,
// and why.
type Unread struct {
	Path string // relative to the root
	Err  error
}

// Dir finds secrets in the configuration files under root.
func Dir(root string) ([]Finding, error) {
	found, _, err := Search(root)
	return found, err
}

// Search is Dir, and says what it leaves out. The data of a database in a container
// (./data/postgres) belongs to another user than the project: nothing stops for it.
// The proxy, which is this user too, can't read it either, so the sandbox doesn't get
// it.
func Search(root string) (found []Finding, unread []Unread, err error) {
	return search(root, false)
}

// SearchParanoid is Search for paranoid mode: nothing is left out as a setting
// (detect.ParanoidSecrets), and what the project calls itself is a secret like any other.
func SearchParanoid(root string) (found []Finding, unread []Unread, err error) {
	return search(root, true)
}

func search(root string, paranoid bool) (found []Finding, unread []Unread, err error) {
	own := detect.OwnNames(nil)
	if !paranoid {
		own = detect.NewOwnNames(OwnNames(root))
	}
	err = walk(root, func(path, rel string, d fs.DirEntry, err error) error {
		if err != nil {
			unread = append(unread, Unread{rel, reason(err)})
			return nil
		}
		if d.IsDir() {
			return nil
		}
		read := readers[fileKind(rel)]
		if read == nil || !d.Type().IsRegular() {
			return nil
		}
		if fi, err := d.Info(); err != nil {
			return nil
		} else if fi.Size() > maxFile {
			unread = append(unread, Unread{rel, ErrLong})
			return nil
		}
		b, err := os.ReadFile(path)
		if err == nil {
			err = func() (err error) {
				defer detect.Caught(&err)
				found = append(found, read(rel, b)...)
				if paranoid {
					found = append(found, wary(fileKind(rel), rel, b)...)
				}
				return nil
			}()
		}
		if err != nil {
			unread = append(unread, Unread{rel, reason(err)})
		}
		return nil
	})
	// What the project calls itself is no secret, and as a password it is hidden where
	// it stands, by the file's own scrub.
	return slices.DeleteFunc(found, func(f Finding) bool { return own.Has(f.Value) }), unread, err
}

// reason is err without the path it was for.
func reason(err error) error {
	if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// walk calls do for what is below root, but for what skipped leaves out. rel is the
// path from root on, with slashes. For what can't be listed there is an err, and it
// goes on beside it. Without root itself there is nothing to go on with.
func walk(root string, do func(path, rel string, d fs.DirEntry, err error) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if path == root {
			return err
		}
		if d != nil && d.IsDir() && slices.Contains(skipped, d.Name()) {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(root, path)
		return do(path, filepath.ToSlash(rel), d, err)
	})
}

// readers find the settings in a file, by its kind (fileKind).
var readers = map[string]func(rel string, b []byte) []Finding{
	"dotenv": func(rel string, b []byte) []Finding { return dotenv(rel, string(b)) },
	"envrc":  func(rel string, b []byte) []Finding { return dotenv(rel, shellSettings(string(b))) },
	"json":   settings,
}

// wary finds what only paranoid mode takes for a secret in a file of that kind.
func wary(kind, rel string, b []byte) (out []Finding) {
	add := func(key, v string) {
		for _, s := range detect.ParanoidSecrets(key, v) {
			if !placeholder(s) {
				out = append(out, Finding{Source: rel, Key: key, Value: s})
			}
		}
	}
	if kind == "json" {
		eachLeaf(b, add)
		return out
	}
	text := string(b)
	if kind == "envrc" {
		text = shellSettings(text)
	}
	eachLine(text, func(key, v string, start int) {
		if !detect.DefaultCredential(text, start, start+len(key), v) {
			add(key, v)
		}
	})
	return out
}

func fileKind(rel string) string {
	rel = anycase.Fold(rel) // a program on a Mac finds .ENV by .env
	name := filepath.Base(rel)
	envrc := name == ".envrc" || strings.HasPrefix(name, ".envrc.") // direnv's
	switch {
	case envrc || dotenvRE.MatchString(name) || strings.Contains("/"+rel, "/.envs/"):
		for _, s := range []string{"example", "sample", "template"} {
			if strings.HasSuffix(name, "."+s) || strings.HasSuffix(name, "-"+s) {
				return "" // placeholders (.env.dev-sample too)
			}
		}
		if envrc {
			return "envrc"
		}
		return "dotenv"
	case strings.HasPrefix(name, "appsettings") && strings.HasSuffix(name, ".json"), name == "secrets.json":
		return "json"
	}
	return ""
}

// dotenvRE matches the names of dotenv files, which scrub.SecretFile knows as
// well: .env.local and prod.env, .env-prod, .environment, Flask's .flaskenv,
// Cloudflare's .dev.vars and act's .secrets.
var dotenvRE = regexp.MustCompile(`^(?:\.env(?:\..*)?|.*\.env|\.env[-_](?:local|dev(?:elopment)?|test(?:ing)?|ci|qa|uat|stag(?:e|ing)|prod(?:uction)?|live|docker)|` +
	`\.environment(?:\..*)?|\.flaskenv|\.dev\.vars(?:\..*)?|\.secrets)$`)

// shellSettingRE is NAME=value in a script. What holds a "$" or a backquote is
// no value: the shell makes one of it.
var shellSettingRE = regexp.MustCompile(`(?:^|[\s;])([A-Za-z_]\w*=(?:"[^"$\x60\\]*"|'[^']*'|[^\s"'$\x60\\;&|()<>]+))(?:$|[\s;&|)])`)

// shellSettings returns the settings of a script as those of a dotenv file.
func shellSettings(text string) string {
	var script, out strings.Builder
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			script.WriteString(line)
		}
	}
	for rest := script.String(); ; {
		m := shellSettingRE.FindStringSubmatchIndex(rest)
		if m == nil {
			return out.String()
		}
		out.WriteString(rest[m[2]:m[3]] + "\n")
		rest = rest[m[3]:]
	}
}

// dotenv reads NAME=value lines. In quotes a value can have several.
func dotenv(src, text string) (out []Finding) {
	eachLine(text, func(key, v string, start int) {
		if !detect.DefaultCredential(text, start, start+len(key), v) {
			out = append(out, value(src, key, v)...)
		}
	})
	return out
}

// eachLine calls do for each NAME=value of text, and where it starts.
func eachLine(text string, do func(key, v string, start int)) {
	at, end := 0, 0 // where the line starts in text, and where the last value of several lines ends
	for _, line := range strings.SplitAfter(text, "\n") {
		start := at + len(line) - len(strings.TrimLeft(line, " \t"))
		if at += len(line); start < end {
			continue
		}
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "export "); ok {
			start += len(line) - len(strings.TrimLeft(rest, " \t"))
			line = strings.TrimSpace(rest)
		}
		i := strings.IndexByte(line, '=')
		if i < 0 || strings.HasPrefix(line, "#") {
			continue
		}
		key, v := strings.TrimSpace(line[:i]), detect.SettingValue(line, i+1)
		if lines, e := detect.SettingLines(text, start+i+1); e > 0 {
			v, end = lines, e
		}
		do(key, v, start)
	}
}

// settings walks a JSON document (appsettings.json, secrets.json).
func settings(src string, b []byte) (out []Finding) {
	eachLeaf(b, func(path, v string) {
		// Everything under ConnectionStrings is one, whatever its name.
		if strings.HasPrefix(strings.ToLower(path), "connectionstrings:") {
			out = append(out, connection(src, path, v)...)
			return
		}
		out = append(out, value(src, path, v)...)
	})
	return out
}

// eachLeaf calls do for each string of the document b, and the names that lead to it.
func eachLeaf(b []byte, do func(path, v string)) {
	var doc any
	if json.Unmarshal(b, &doc) != nil {
		return
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		path = path[max(0, len(path)-maxPath):]
		switch v := v.(type) {
		case map[string]any:
			for k, c := range v {
				p := k
				if path != "" {
					p = path + ":" + k // .NET's configuration path
				}
				walk(p, c)
			}
		case []any:
			for i, c := range v {
				walk(fmt.Sprintf("%s:%d", path, i), c)
			}
		case string:
			do(path, v)
		}
	}
	walk("", doc)
}

// value is what a NAME=value pair holds: the value of a secret's name, and
// the password in a connection string or URL whatever the name.
func value(src, key, v string) []Finding {
	if v == "" {
		return nil
	}
	// The data source name of Go's MySQL driver (user:password@tcp(host)/db)
	// is no secret beyond its password, though its name may say so.
	if s, e, ok := detect.WholeDSN(v); ok {
		if placeholder(v[s:e]) {
			return nil
		}
		return []Finding{{Source: src, Key: key + " (password)", Value: v[s:e]}}
	}
	if parts := connection(src, key, v); len(parts) > 0 {
		return parts
	}
	name := detect.EnglishName(key)
	if placeholder(v) || !secretName.MatchString(name) && !(keyName.MatchString(name) && detect.Random(v)) {
		return nil
	}
	var out []Finding
	for _, s := range detect.SettingSecrets(key, v) {
		out = append(out, Finding{Source: src, Key: key, Value: s})
	}
	return out
}

var connPair = regexp.MustCompile(`(?:^|;)\s*([A-Za-z][A-Za-z0-9 _]*?)\s*=\s*("[^"]*"|'[^']*'|[^;]*)`)

// connection returns the password of a URL with user information
// (postgres://user:pass@host), or each password and key of a connection
// string (Server=…;Password=…, host=… password=…, cache:6379,password=…),
// the fields that the scrub redacts in one (detect's connSecrets).
func connection(src, key, v string) []Finding {
	if u, err := url.Parse(v); err == nil && u.Scheme != "" && u.User != nil {
		if p, ok := u.User.Password(); ok && !placeholder(p) && !detect.DefaultPassword(u.User.Username(), p) {
			return []Finding{{Source: src, Key: key + " (password)", Value: p}}
		}
		return nil
	}
	var out []Finding
	if fs, ok := detect.ConnectionSecrets(key, v); ok {
		for _, f := range fs {
			kind := " (key)"
			if f.Type == marker.Password {
				kind = " (password)"
			}
			if p := v[f.Start:f.End]; !placeholder(p) {
				out = append(out, Finding{Source: src, Key: key + kind, Value: p})
			}
		}
		return out
	}
	for _, m := range connPair.FindAllStringSubmatch(v, -1) {
		name, kind := strings.ToLower(strings.ReplaceAll(m[1], " ", "")), ""
		switch {
		case strings.HasSuffix(name, "password") || name == "pwd" || name == "pass":
			kind = " (password)"
		case strings.HasSuffix(name, "key") || strings.HasSuffix(name, "secret") || strings.HasSuffix(name, "token") ||
			strings.HasSuffix(name, "signature"):
			kind = " (key)"
		}
		if p := strings.Trim(strings.TrimSpace(m[2]), `"'`); kind != "" && !placeholder(p) {
			out = append(out, Finding{Source: src, Key: key + kind, Value: p})
		}
	}
	return out
}

// placeholder: values that stand for a secret rather than being one, and
// the words of detect's list. What discover finds is declared, and a
// declared value is matched wherever its bytes are: a word of the list
// must not get there unless the user declares it by hand.
func placeholder(v string) bool {
	return len(v) < 4 || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$(") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "{{") && strings.HasSuffix(v, "}}") ||
		strings.Contains(v, "__redacted_") || detect.CommonWord(v) || strings.Trim(strings.ToLower(v), "x*.") == ""
}

// Runner runs a command and returns its standard output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Kube reads the Secrets of every namespace the context can list, with
// kubectl. Service account tokens are included: they are credentials.
// Helm's release records are not: they hold the chart's values, compressed.
func Kube(ctx context.Context, run Runner, kubeContext string) ([]Finding, error) {
	out, err := run(ctx, "kubectl", "--context", kubeContext, "get", "secrets", "--all-namespaces", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("discover: kubectl get secrets: %w", err)
	}
	var list struct {
		Items []struct {
			Type     string `json:"type"`
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("discover: kubectl's answer: %w", err)
	}
	var fs []Finding
	for _, it := range list.Items {
		if it.Type == "helm.sh/release.v1" {
			continue
		}
		src := "kube:" + kubeContext + "/" + it.Metadata.Namespace + "/" + it.Metadata.Name
		keys := make([]string, 0, len(it.Data))
		for k := range it.Data {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if k == "namespace" || strings.HasSuffix(k, "ca.crt") {
				continue // public: a name, a CA certificate
			}
			b, err := base64.StdEncoding.DecodeString(it.Data[k])
			if err != nil || !utf8.Valid(b) || placeholder(string(b)) || len(b) > 4096 {
				continue // binary or too large to be matched as text
			}
			fs = append(fs, Finding{Source: src, Key: k, Value: strings.TrimSpace(string(b))})
		}
	}
	return fs, nil
}

// sensitiveName matches a file name that holds an email address, an IPv4
// address or a long number (an ID, a card, a phone).
var sensitiveName = regexp.MustCompile(`[^@/\s]+@[^@/\s]+\.[A-Za-z]{2,}|(^|[^0-9.])[0-9]{1,3}(\.[0-9]{1,3}){3}(\.?[^0-9.]|$)|[0-9]{11,19}`)

// migrationTime is the time a Rails migration's name starts with
// (20120222223509_create_users.rb): fourteen digits that are a date and a
// time, no ID.
var migrationTime = regexp.MustCompile(`^(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])(?:[01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]_`)

// Names returns the workspace-relative paths whose names look like they
// hold personal data or addresses. The agent sees file names as they are,
// and a name the model gets as a marker can't be named back, so the user
// is told, nothing more.
func Names(root string) ([]string, error) {
	var out []string
	err := walk(root, func(_, rel string, d fs.DirEntry, err error) error {
		if err == nil && sensitiveName.MatchString(migrationTime.ReplaceAllString(d.Name(), "")) {
			out = append(out, rel)
		}
		return nil
	})
	return out, err
}
