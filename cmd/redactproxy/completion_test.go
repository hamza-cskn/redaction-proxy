package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// flagNames returns the names of the flags a function of this package defines
// (fs.String, fs.StringVar, fs.Var, ...), read from the source so a new
// flag can't be missing from the completion.
func flagNames(t *testing.T, fn string) []string {
	t.Helper()
	srcs, _ := filepath.Glob("*.go")
	var decls []ast.Decl
	for _, src := range srcs {
		if strings.HasSuffix(src, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), src, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		decls = append(decls, f.Decls...)
	}
	var names []string
	for _, d := range decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != fn {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !strings.HasPrefix(sel.Sel.Name, "String") && !strings.HasPrefix(sel.Sel.Name, "Bool") &&
				sel.Sel.Name != "Var" && sel.Sel.Name != "Int" && sel.Sel.Name != "Func" {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "fs" {
				return true
			}
			for _, a := range call.Args {
				if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					s, _ := strconv.Unquote(lit.Value)
					names = append(names, "-"+s)
					break
				}
			}
			return true
		})
	}
	if len(names) == 0 {
		t.Fatalf("no flags found in %s", fn)
	}
	return names
}

func TestCompletionCoversEveryFlag(t *testing.T) {
	for cmd, fn := range map[string]string{"launch": "launchCmd", "approvals": "approvalsCmd", "login": "run", "discover": "discoverCmd"} {
		want := flagNames(t, fn)
		if cmd == "login" {
			want = []string{"-agent-base"} // run's only flag set is login's
		}
		got := strings.Fields(completionFlags[cmd])
		for _, f := range want {
			if !slices.Contains(got, f) {
				t.Errorf("redactproxy %s %s is not completed", cmd, f)
			}
		}
	}
}

// What the shell offers, from the script itself.
func TestCompletionBash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	var script bytes.Buffer
	if err := completionCmd([]string{"bash"}, &script); err != nil {
		t.Fatal(err)
	}
	complete := func(words ...string) []string {
		t.Helper()
		var line string
		for _, w := range words {
			line += " " + strconv.Quote(w)
		}
		sh := script.String() + "\nCOMP_WORDS=(" + line + ")\nCOMP_CWORD=" + strconv.Itoa(len(words)-1) +
			"\n_redactproxy\nprintf '%s\\n' \"${COMPREPLY[@]}\"\n"
		out, err := exec.Command("bash", "--norc", "--noprofile", "-c", sh).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", words, err, out)
		}
		return strings.Fields(string(out))
	}
	for _, c := range []struct {
		words []string
		want  []string
	}{
		{[]string{"redactproxy", ""}, []string{"approvals", "completion", "discover", "launch", "login"}},
		{[]string{"redactproxy", "la"}, []string{"launch"}},
		{[]string{"redactproxy", "launch", "-pol"}, []string{"-policy-file"}},
		{[]string{"redactproxy", "approvals", ""}, []string{"approve", "deny", "list"}},
		{[]string{"redactproxy", "completion", ""}, []string{"bash", "zsh"}},
	} {
		got := complete(c.words...)
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.words, got, c.want)
		}
	}
}

func TestCompletionZshParses(t *testing.T) {
	var script bytes.Buffer
	if err := completionCmd([]string{"zsh"}, &script); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("zsh"); err != nil {
		t.Skip("no zsh")
	}
	// Loaded as a user's .zshrc would: compinit first.
	sh := "autoload -U compinit && compinit -u\n" + script.String() + "\n(( $+_comps[redactproxy] )) || exit 3\n"
	if out, err := exec.Command("zsh", "-f", "-c", sh).CombinedOutput(); err != nil {
		t.Fatalf("zsh: %v\n%s", err, out)
	}
	if err := completionCmd([]string{"fish"}, &script); err == nil {
		t.Error("an unknown shell was accepted")
	}
}
