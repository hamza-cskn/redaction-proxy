package fsproj

import (
	"fmt"
	"path"
)

// GitDir puts an empty .git into the projection. Programs look whether there is
// one before they ask git anything (husky, setuptools-scm), or want a place for
// their hooks (yorkie, lefthook). What the sandbox writes in it stays in there, as
// with all that a disk takes for a .git (gitName), and the next start removes it.
//
// Not where the tree has a pom.xml. The plugin that Maven projects have for the id
// of the commit reads the .git itself. Told to go on without a repository, it does
// so where there is no .git, and stops the build at an empty one. Nothing that
// Maven runs gains by an empty one.
func (p *Projector) GitDir() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for f := range p.byReal {
		if path.Base(f) == "pom.xml" {
			return nil
		}
	}
	if err := p.proj.Mkdir(".git", 0o755); err != nil {
		return fmt.Errorf("fsproj: projection: %w", err)
	}
	return nil
}
