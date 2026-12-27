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

// goFuncs parses the package's non-test sources.
func goFuncs(t *testing.T) map[string]*ast.FuncDecl {
	t.Helper()
	srcs, _ := filepath.Glob("*.go")
	fns := map[string]*ast.FuncDecl{}
	for _, src := range srcs {
		if strings.HasSuffix(src, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), src, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				fns[fd.Name.Name] = fd
			}
		}
	}
	return fns
}

// flagNames returns the names of the flags a function defines on its
// FlagSet fs (fs.String, fs.StringVar, fs.Var, fs.Func, ...), read from the
// source so a new flag can't be missing from the completion.
func flagNames(fd *ast.FuncDecl) []string {
	var names []string
	ast.Inspect(fd, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !strings.HasPrefix(sel.Sel.Name, "String") && !strings.HasPrefix(sel.Sel.Name, "Bool") &&
			!strings.HasPrefix(sel.Sel.Name, "Int") && sel.Sel.Name != "Var" && sel.Sel.Name != "Func" {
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
	slices.Sort(names)
	return names
}

// dispatch reads run's `if ... args[0] == "name" { return nameFunc(...) }`
// chain: the subcommands and the function each one calls.
func dispatch(t *testing.T, run *ast.FuncDecl) map[string]string {
	t.Helper()
	cmds := map[string]string{}
	for _, st := range run.Body.List {
		ifs, ok := st.(*ast.IfStmt)
		if !ok {
			continue
		}
		var name string
		ast.Inspect(ifs.Cond, func(n ast.Node) bool {
			if b, ok := n.(*ast.BinaryExpr); ok && b.Op == token.EQL {
				if lit, ok := b.Y.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					name, _ = strconv.Unquote(lit.Value)
				}
			}
			return true
		})
		if name == "" || len(ifs.Body.List) != 1 {
			continue
		}
		ret, ok := ifs.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			continue
		}
		call, ok := ret.Results[0].(*ast.CallExpr)
		if !ok {
			continue
		}
		if id, ok := call.Fun.(*ast.Ident); ok {
			cmds[name] = id.Name
		}
	}
	if len(cmds) == 0 {
		t.Fatal("no subcommands found in run")
	}
	return cmds
}

// The completion offers exactly main's subcommands and, for each one and
// for the proxy itself, exactly the flags its source defines.
func TestCompletionMatchesSource(t *testing.T) {
	fns := goFuncs(t)
	cmds := dispatch(t, fns["run"])
	cmds[""] = "parse"
	for cmd := range completionFlags {
		if _, ok := cmds[cmd]; !ok {
			t.Errorf("completion offers %q, which isn't a subcommand", cmd)
		}
	}
	for cmd, fn := range cmds {
		if cmd == "launch" {
			fn = "launchFlags"
		}
		got, ok := completionFlags[cmd]
		if !ok {
			t.Errorf("subcommand %q is not completed", cmd)
			continue
		}
		fd := fns[fn]
		if fd == nil {
			t.Fatalf("no function %s for %q", fn, cmd)
		}
		gotFlags := strings.Fields(got)
		slices.Sort(gotFlags)
		if want := flagNames(fd); !slices.Equal(gotFlags, want) {
			t.Errorf("%q: completion has %q, %s defines %q", cmd, gotFlags, fn, want)
		}
	}
}

// The script names the flags whose value is a path: each is a flag that there is.
func TestCompletionPathFlags(t *testing.T) {
	var all []string
	for _, flags := range completionFlags {
		all = append(all, strings.Fields(flags)...)
	}
	_, cases, _ := strings.Cut(bashCompletion, "case $prev in\n")
	cases, _, _ = strings.Cut(cases, "\n\tesac")
	named := 0
	for l := range strings.Lines(cases) {
		if l = strings.TrimSpace(l); !strings.HasPrefix(l, "-") {
			continue
		}
		for _, f := range strings.Split(strings.TrimSuffix(l, ")"), "|") {
			if named++; !slices.Contains(all, f) {
				t.Errorf("the script names %s, which is no flag of any command", f)
			}
		}
	}
	if named == 0 {
		t.Error("the script names no flag")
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
		{[]string{"redactproxy", ""}, []string{"acp", "acp-bridge", "approvals", "audit", "completion", "databases", "discover", "doctor", "firewall", "health", "key", "launch", "reach", "reset", "routes", "selftest", "setup", "stop", "tui", "unpack", "version"}},
		{[]string{"redactproxy", "la"}, []string{"launch"}},
		{[]string{"redactproxy", "launch", "-pol"}, []string{"-policy-file"}},
		{[]string{"redactproxy", "launch", "-ssh"}, []string{"-ssh-key", "-ssh-known-hosts"}},
		{[]string{"redactproxy", "reset", "-"}, []string{"-forget", "-state-dir", "-workspace", "-yes"}},
		{[]string{"redactproxy", "approvals", ""}, []string{"approve", "deny", "list"}},
		{[]string{"redactproxy", "completion", ""}, []string{"bash", "zsh"}},
		{[]string{"redactproxy", "unpack", ""}, []string{"gitpack", "gzip", "zip"}},
		{[]string{"redactproxy", "discover", "-"}, []string{"-kube-context", "-out", "-workspace"}},
		{[]string{"redactproxy", "-debug"}, []string{"-debug-vendor"}},
		{[]string{"redactproxy", "-store-key-file", "k", "-declared-f"}, []string{"-declared-file"}},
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
