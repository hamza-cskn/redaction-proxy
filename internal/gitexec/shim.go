package gitexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
)

// The shim's settings, in the agent container's environment.
const (
	URLEnv      = "REDACTPROXY_GIT_URL"      // the proxy's git endpoint
	WorkTreeEnv = "REDACTPROXY_GIT_WORKTREE" // the workspace whose .git the proxy holds
)

// Shim is "git" in the agent container. A command that concerns the user's
// repository goes to the proxy. For any other (a clone in /tmp) the image's own
// git runs (route). It returns the exit code.
func Shim(args []string, stdout, stderr io.Writer) int {
	url, tree := os.Getenv(URLEnv), os.Getenv(WorkTreeEnv)
	dir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(stderr, "git:", err)
		return refused
	}
	if url == "" || tree == "" {
		return realGit(args, stderr, "git: not installed in this container")
	}
	none := "git: this command isn't about the repository in " + tree + ", which the proxy has a git for. " +
		"It needs one of the sandbox's own, and the sandbox's image has none: add git to it (launch -sandbox-dockerfile)"
	call, own := route(args, dir, tree, os.Getenv)
	if own {
		return realGit(args, stderr, none)
	}
	body, _ := json.Marshal(call)
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(stderr, "git: the proxy doesn't answer:", err)
		return refused
	}
	defer resp.Body.Close()
	var r Reply
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&r) != nil {
		fmt.Fprintln(stderr, "git: unexpected answer from the proxy:", resp.Status)
		return refused
	}
	io.WriteString(stdout, r.Stdout)
	io.WriteString(stderr, r.Stderr)
	if r.Own {
		return realGit(args, stderr, none)
	}
	return r.Code
}

// realGit replaces the shim with the next git on PATH, or says that there is
// none.
func realGit(args []string, stderr io.Writer, none string) int {
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(d, "git")
		if real, err := filepath.EvalSymlinks(p); err != nil || real == self {
			continue
		}
		err := syscall.Exec(p, append([]string{"git"}, args...), os.Environ())
		fmt.Fprintln(stderr, "git:", err)
		return refused
	}
	fmt.Fprintln(stderr, none)
	return 127
}
