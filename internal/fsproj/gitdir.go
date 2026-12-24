package fsproj

import (
	"bytes"
	"fmt"
	"path"
)

// GitDir puts a .git without a commit into the projection. Programs look whether
// there is one before they ask git anything (husky, setuptools-scm), or want a place
// for their hooks (yorkie, lefthook). Those that read it themselves (JGit, libgit2)
// take a folder for a repository that has these three names in it. Nothing in it is
// the user's. What the sandbox writes there stays there, as with all that a disk
// takes for a .git (gitName), and the next start removes it.
//
// Not where a pom.xml has the plugin for the id of the commit. Told to go on without
// a repository, it does so where there is no .git, and stops the build at one that
// has no commit.
func (p *Projector) GitDir() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for f := range p.byReal {
		if path.Base(f) != "pom.xml" {
			continue
		}
		if b, err := p.real.ReadFile(f); err != nil || bytes.Contains(b, []byte("git-commit-id")) {
			return nil
		}
	}
	var err error
	for _, dir := range []string{".git", ".git/objects", ".git/refs"} {
		if err == nil {
			err = p.proj.Mkdir(dir, 0o755)
		}
	}
	if err == nil {
		err = p.proj.WriteFile(".git/HEAD", []byte("ref: refs/heads/main\n"), 0o644)
	}
	if err != nil {
		return fmt.Errorf("fsproj: projection: %w", err)
	}
	return nil
}
