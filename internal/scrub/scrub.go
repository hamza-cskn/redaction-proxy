// Package scrub is the pre-session scrub (design §9, §10.1): before a
// session starts, secret files in the workspace, the container's
// environment and mounted credential files are scanned; their secrets go to
// the store, and the sandbox gets copies holding markers. Nothing is changed
// in place: the copies go into an overlay (D-33).
package scrub

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/anycase"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Files lists the files under root, tracked or not, ignored ones included
// (.env is usually ignored), relative and slash-separated. A tracked secret
// file can be scrubbed like any other: the agent's git runs in the proxy,
// on the real files (gitexec).
func Files(root string) ([]string, error) {
	cmd := exec.Command("git", "ls-files", "--cached", "--others", "-z")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return walkAll(root)
	}
	var files []string
	for _, f := range bytes.Split(out, []byte{0}) {
		// A conflicted file is listed once per stage.
		if len(f) > 0 && !slices.Contains(files, string(f)) {
			files = append(files, string(f))
		}
	}
	return files, nil
}

func walkAll(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	return files, err
}

var (
	secretNameRE = regexp.MustCompile(`(?i)^(?:\.env(?:\..+)?|.+\.env|credentials(?:\.json|\.ya?ml)?|\.npmrc|\.pypirc|\.netrc|_netrc|\.pgpass|\.git-credentials|` +
		`id_(?:rsa|dsa|ecdsa|ed25519)|.+\.(?:key|pem|p12|pfx|jks|keystore|tfvars|tfstate)|secrets?\.(?:ya?ml|json|toml|env)|` +
		`service[-_]?account.*\.json|kubeconfig|\.htpasswd|\.vault-token|\.dockercfg|userlist\.txt|` +
		// What a project calls the file when it isn't .env: direnv's, Flask's
		// and Cloudflare's, act's, dynaconf's and Phoenix's.
		`\.env[-_](?:local|dev(?:elopment)?|test(?:ing)?|ci|qa|uat|stag(?:e|ing)|prod(?:uction)?|live|docker)|` +
		`\.environment(?:\..+)?|\.envrc(?:\..+)?|\.flaskenv|\.dev\.vars(?:\..+)?|\.secrets?(?:\.(?:ya?ml|json|toml|env))?|.+\.secret\.exs)$`)
	// Examples and templates hold placeholders, not secrets.
	templateRE = regexp.MustCompile(`(?i)\.(?:example|sample|template|dist|tmpl)$`)
	// What has an ordinary name, and is known by the directory that it is in.
	inDirs = []string{".aws/credentials", ".aws/config", ".docker/config.json", ".kube/config", ".config/gh/hosts.yml"}
)

// SecretFile reports whether a path names a file that holds secrets.
func SecretFile(p string) bool {
	p = filepath.ToSlash(p)
	base := path.Base(p)
	if templateRE.MatchString(base) {
		return false
	}
	p = anycase.Fold(p)
	return secretNameRE.MatchString(path.Base(p)) || strings.Contains("/"+p, "/.envs/") || slices.ContainsFunc(inDirs, func(f string) bool { return strings.HasSuffix(p, f) })
}

// SecretSomewhere reports whether SecretFile is true for p in some directory:
// p is a path from one that nobody knows.
func SecretSomewhere(p string) bool {
	return SecretFile(p) || slices.ContainsFunc(inDirs, func(f string) bool { return strings.HasSuffix(f, "/"+anycase.Fold(filepath.ToSlash(p))) })
}

// Workspace scrubs the secret files among files (paths relative to root)
// and returns their scrubbed copies, by path.
func Workspace(root string, files []string, eng *detect.Engine) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, rel := range files {
		if !SecretFile(rel) || inDependencies(rel) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if errors.Is(err, os.ErrNotExist) {
			continue // tracked, and deleted from the working tree
		}
		if err != nil {
			return nil, fmt.Errorf("scrub: %s: %w", rel, err)
		}
		s, err := File(rel, b, eng)
		if err != nil {
			return nil, err
		}
		out[rel] = s
	}
	return out, nil
}

// inDependencies: package caches hold other people's example files.
func inDependencies(rel string) bool {
	return strings.HasPrefix(rel, "node_modules/") || strings.Contains(rel, "/node_modules/")
}

// File scrubs one secret file; ref names it in the store (a workspace path,
// or the mount it came from). A binary file — a keystore, a PKCS#12 bundle —
// can't hold a marker inside, so it is replaced whole.
func File(ref string, content []byte, eng *detect.Engine) ([]byte, error) {
	o := store.Origin{Source: store.SourceFile, Ref: ref}
	if !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
		t := marker.PrivateKey
		if strings.HasSuffix(strings.ToLower(ref), ".p12") || strings.HasSuffix(strings.ToLower(ref), ".pfx") {
			t = marker.Certificate
		}
		res, err := eng.RedactAs(string(content), t, "secret-file", o)
		if err != nil {
			return nil, err
		}
		return []byte(res.Text), nil
	}
	res, err := eng.Redact(string(content), detect.ProfileSecretHeavy, o)
	if err != nil {
		return nil, err
	}
	return []byte(res.Text), nil
}

// Env scrubs environment entries (NAME=value); a value is redacted with its
// name as context, so GITHUB_TOKEN or DB_PASSWORD mark it as a secret.
func Env(env []string, eng *detect.Engine) ([]string, error) {
	out := make([]string, len(env))
	for i, kv := range env {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || val == "" {
			out[i] = kv
			continue
		}
		res, err := eng.RedactField(name, val, detect.ProfileSecretHeavy, store.Origin{Source: store.SourceFile, Ref: "env:" + name})
		if err != nil {
			return nil, fmt.Errorf("scrub: %s can't be searched for secrets, and the sandbox may not have it as it is: %w", name, err)
		}
		out[i] = name + "=" + res.Text
	}
	return out, nil
}

// WriteOverlay writes scrubbed copies into dir (the overlay's upper layer),
// readable by any user: the agent's user in the container need not be the
// launcher's. On the host the launcher's state directory (0700) keeps them
// to their owner.
func WriteOverlay(dir string, files map[string][]byte) error {
	for rel, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if !strings.HasPrefix(p, filepath.Clean(dir)+string(filepath.Separator)) {
			return fmt.Errorf("scrub: %q leaves the overlay", rel)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}
