package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// A conversation-sized text: code, prose and a few secrets.
func benchText() string {
	var b strings.Builder
	for i := 0; b.Len() < 100_000; i++ {
		b.WriteString("func handler(w http.ResponseWriter, r *http.Request) {\n\tctx := r.Context()\n\tuser, err := db.FindUser(ctx, r.URL.Query().Get(\"id\"))\n\tif err != nil {\n\t\treturn\n\t}\n}\n")
		b.WriteString("The deployment uses the staging cluster; see the README for the steps and the config file for options.\n")
		if i%20 == 0 {
			b.WriteString("export GITHUB_TOKEN=ghp_" + "1234567890abcdefghijklmnopqrstuvwxYZ\n")
		}
	}
	return b.String()
}

func BenchmarkScanLarge(b *testing.B) {
	st, err := store.Open(b.TempDir()+"/s", make([]byte, 32), "bench")
	if err != nil {
		b.Fatal(err)
	}
	e, text := New(st, Config{}), benchText()
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		e.Scan(text, ProfileDefault)
	}
}

func BenchmarkScanSmall(b *testing.B) {
	st, err := store.Open(b.TempDir()+"/s", make([]byte, 32), "bench")
	if err != nil {
		b.Fatal(err)
	}
	e := New(st, Config{})
	for b.Loop() {
		e.Scan("user_id", ProfileDefault)
	}
}
