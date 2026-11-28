package gitexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// The shim's settings, in the agent container's environment.
const (
	URLEnv      = "REDACTPROXY_GIT_URL"      // the proxy's git endpoint
	WorkTreeEnv = "REDACTPROXY_GIT_WORKTREE" // the workspace whose .git the proxy holds
)

// Shim is "git" in the agent container. Inside the workspace the command
// goes to the proxy; anywhere else (a clone in /tmp) the real git runs. It
// returns the exit code.
func Shim(args []string, stdout, stderr io.Writer) int {
	url, tree := os.Getenv(URLEnv), os.Getenv(WorkTreeEnv)
	dir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(stderr, "git:", err)
		return refused
	}
	if url == "" || tree == "" || (dir != tree && !strings.HasPrefix(dir, tree+"/")) {
		return realGit(args, stderr)
	}
	body, _ := json.Marshal(Call{Args: args, Dir: dir})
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
	return r.Code
}

// realGit replaces the shim with the next git on PATH.
func realGit(args []string, stderr io.Writer) int {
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
	fmt.Fprintln(stderr, "git: not installed in this container")
	return 127
}
