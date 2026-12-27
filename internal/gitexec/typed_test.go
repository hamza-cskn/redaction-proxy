package gitexec

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What the sandbox types is in the user's file, in the commit's message and in the names
// of a branch and a tag as it typed it. What git prints for the sandbox has the marker in
// all of them, as it had when the file held the marker: the sandbox learns nothing new.
func TestGitWithATypedValue(t *testing.T) {
	const route = "/api/v1/auth/email/login"
	o := newOrigin(t, httpsRemote, nil)
	mk, err := o.st.Register(route, marker.Password, store.Origin{Source: store.SourceFile, Ref: "docs/changes.md"})
	if err != nil {
		t.Fatal(err)
	}
	text := "export const login = '" + route + "'\n"
	o.write(o.proj, "src/routes.ts", text)
	o.git("add", "-A")
	if r := o.run("diff", "--cached"); r.Code != 0 || strings.Contains(r.Stdout, route) || !strings.Contains(r.Stdout, "+export const login = '"+mk+"'") {
		t.Errorf("git diff for the sandbox: %+v", r)
	}
	o.git("commit", "-m", "add "+route)
	o.git("branch", "routes"+route)
	o.git("tag", "v1"+route)
	if got := o.read(o.real, "src/routes.ts"); got != text {
		t.Errorf("the user's file: %q", got)
	}
	if got := o.host("log", "-1", "--format=%s"); strings.TrimSpace(got) != "add "+route {
		t.Errorf("the commit's message: %q", got)
	}
	if got := o.host("for-each-ref", "--format=%(refname)", "refs/heads/routes", "refs/tags/v1"); !strings.Contains(got, "refs/heads/routes"+route) || !strings.Contains(got, "refs/tags/v1"+route) {
		t.Errorf("the branch and the tag: %q", got)
	}
	for _, args := range [][]string{{"log", "-1", "--format=%s"}, {"branch", "--list"}, {"tag", "-l"}, {"show", "HEAD"}} {
		if r := o.run(args...); r.Code != 0 || strings.Contains(r.Stdout, route) || !strings.Contains(r.Stdout, mk) {
			t.Errorf("git %v for the sandbox: %+v", args, r)
		}
	}
	// A new file with a plain value in its name is there for git, under the marker; one with
	// a token in its name is not there, as before.
	word, err := o.st.Register("sommer-wind", marker.Password, store.Origin{Source: store.SourceFile, Ref: "docs/changes.md"})
	if err != nil {
		t.Fatal(err)
	}
	tok := testkit.GitHub(8201)
	if _, err := o.st.Register(tok, marker.Token, store.Origin{Source: store.SourceFile, Ref: "docs/changes.md"}); err != nil {
		t.Fatal(err)
	}
	o.write(o.proj, "sommer-wind.md", "notes\n")
	o.write(o.proj, tok+".md", "notes\n")
	if r := o.run("status", "--porcelain"); r.Code != 0 || strings.TrimSpace(r.Stdout) != "?? "+word+".md" {
		t.Errorf("git status for the sandbox: %+v", r)
	}
	o.remove("sommer-wind.md")
	o.remove(tok + ".md")
	o.run("status")
	// The push of a password that the remote doesn't have waits for the user, as the push of
	// any such line does. With the marker in the file it was refused for good.
	if r := o.run("push", "origin", "main"); r.Code != refused || len(o.st.Pending()) != 1 {
		t.Errorf("the push: %+v, pending %+v", r, o.st.Pending())
	}
}
