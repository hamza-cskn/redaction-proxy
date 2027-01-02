package gitexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
)

// ListCommand is git with args in real, a repository of the user's, for what it tracks
// and ignores (fsproj). It reads no settings of theirs, and so not whether they
// trust the repository of another user: their own git said yes, or the launcher
// had started nothing (launch.Folder).
func ListCommand(ctx context.Context, real string, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", real, "-c", "safe.directory=" + real, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Env = []string{"HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "PATH=/usr/bin:/bin"}
	return cmd
}

// Lister is ListCommand for the projection of real (fsproj.Config.Git); nil where that is
// no repository.
func Lister(real string) func(ctx context.Context, args ...string) ([]byte, error) {
	if fi, err := os.Lstat(filepath.Join(real, ".git")); err != nil || !fi.IsDir() {
		return nil
	}
	return func(ctx context.Context, args ...string) ([]byte, error) {
		out, err := ListCommand(ctx, real, args).Output()
		return out, Said(err)
	}
}
