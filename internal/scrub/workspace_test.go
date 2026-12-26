package scrub

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"redactproxy/internal/detect"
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
