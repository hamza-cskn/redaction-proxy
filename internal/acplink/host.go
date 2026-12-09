package acplink

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Host is the link's end on the host: the command an editor starts as its
// agent. It copies the editor's lines to the proxy at addr and the proxy's
// bytes to the editor, until one of them ends. An editor that ends is no
// error.
//
// The one thing it does to a line: a session's cwd that names the
// workspace otherwise than the launcher did (/tmp for /private/tmp, a
// symlinked folder, another letter case) is written as the launcher wrote
// it. The file system says whether two names are one directory, and only
// the host has it; the proxy goes on knowing one name of one workspace.
func Host(ctx context.Context, addr, password, workspace string, editor io.Reader, toEditor io.Writer) error {
	conn, err := Dial(ctx, addr, password)
	if err != nil {
		return err
	}
	defer conn.Close()
	ended := make(chan error, 2)
	go func() {
		_, err := io.Copy(toEditor, conn)
		if err == nil {
			err = errors.New("the proxy ended the connection: the agent ended, or the sandbox stopped")
		}
		ended <- err
	}()
	go func() {
		r := bufio.NewReaderSize(editor, 64<<10)
		for {
			// A line that doesn't fit the buffer goes on as it comes.
			line, err := r.ReadSlice('\n')
			if bytes.Contains(line, []byte(`"cwd"`)) && err == nil {
				line = respell(line, workspace)
			}
			if _, werr := conn.Write(line); werr != nil {
				return // the other copy says why
			}
			if err != nil && err != bufio.ErrBufferFull {
				ended <- nil
				return
			}
		}
	}()
	return <-ended
}

// respell returns a JSON-RPC line with params.cwd as the launcher spells
// the workspace, or the line as it is.
func respell(line []byte, workspace string) []byte {
	var msg, params map[string]json.RawMessage
	var cwd string
	if json.Unmarshal(line, &msg) != nil || json.Unmarshal(msg["params"], &params) != nil || json.Unmarshal(params["cwd"], &cwd) != nil {
		return line
	}
	spelled := Spelled(cwd, workspace)
	if spelled == cwd {
		return line
	}
	params["cwd"], _ = json.Marshal(spelled)
	msg["params"], _ = json.Marshal(params)
	out, err := json.Marshal(msg)
	if err != nil {
		return line
	}
	return append(out, '\n')
}

// Spelled returns the path p as it is spelled under workspace, when p is
// the workspace's directory or lies in it by another name; else p.
func Spelled(p, workspace string) string {
	if !filepath.IsAbs(p) || p == workspace || strings.HasPrefix(p, workspace+string(filepath.Separator)) {
		return p
	}
	ws, err := os.Stat(workspace)
	if err != nil {
		return p
	}
	rest := ""
	for dir := filepath.Clean(p); ; dir = filepath.Dir(dir) {
		if fi, err := os.Stat(dir); err == nil && os.SameFile(fi, ws) {
			return filepath.Join(workspace, rest)
		}
		if dir == filepath.Dir(dir) {
			return p
		}
		rest = filepath.Join(filepath.Base(dir), rest)
	}
}
