package fsproj

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/database"
	"redactproxy/internal/testkit"
)

func (r *rig) wantNamed(when, want string) {
	r.t.Helper()
	slices.Sort(r.named)
	if got := strings.Join(slices.Compact(r.named), ", "); got != want {
		r.t.Errorf("%s: the user is told of %q, want %q", when, got, want)
	}
}

// Files as projects have them, and the databases that the first launch tells the user of.
func TestDatabasesThatFilesName(t *testing.T) {
	pw := testkit.Entropy(20, 2500)
	url := "DATABASE_URL=postgres://app:" + pw + "@localhost:5432/app\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"several, and one twice": {map[string]string{".env": url + "REDIS_URL=redis://:" + pw + "@127.0.0.1:6380/0\n", "web/.env": url}, "localhost:5432 PostgreSQL, localhost:6380 Redis"},
		"a compose file and its .env": {map[string]string{"docker/.env": "PG_PASSWORD=" + pw + "\nPG_PORT=5433\n",
			"docker/docker-compose.yml": "services:\n  app:\n    environment:\n      DATABASE_URL: postgres://app:${PG_PASSWORD}@localhost:${PG_PORT}/app\n"}, "localhost:5433 PostgreSQL"},
		"documentation":              {map[string]string{"README.md": "Put this into your .env:\n\n    " + url}, "localhost:5432 PostgreSQL"},
		"another server in the .env": {map[string]string{".env": "DB_CONNECTION=mysql\nDB_HOST=db.dev.corp\nDB_PASSWORD=" + pw + "\n"}, "db.dev.corp:3306 MySQL"},
		"one that code names":        {map[string]string{"db_test.go": "const dsn = \"postgres://app:pw@db.example.com/app\"\n"}, ""},
		"a compose file's service":   {map[string]string{".env": "DATABASE_URL=postgres://app:" + pw + "@db:5432/app\n"}, ""},
		"a dependency's file":        {map[string]string{"node_modules/x/.env": url}, ""},
		"none":                       {map[string]string{"main.go": "package main\n"}, ""},
	} {
		t.Run(name, func(t *testing.T) { newRig(t, false, c.files).wantNamed("at the first launch", c.want) })
	}
}

// Once a sandbox ran, an address in the files can be its own: the user is told of none.
// Each of these named or opened one before.
func TestSandboxNamesNoDatabase(t *testing.T) {
	const evil = "evil.dev.corp"
	compose := "services:\n  app:\n    environment:\n      A: postgres://app:pw@${DB_HOST:-" + evil + "}/app\n      B: postgres://app:pw@localhost:${DB_PORT:-0000009001}/app\n"
	for name, do := range map[string]func(*rig){
		"it writes one": func(r *rig) { r.sandboxWrite("a/.env", "A=postgres://app:pw@"+evil+"/app\n") },
		"it deletes the .env that a compose file's defaults stand behind": func(r *rig) {
			r.sandboxWrite("x/.env", "DB_HOST=db\nDB_PORT=1\n")
			r.sync()
			r.sandboxWrite("x/compose.yml", compose)
			r.sync()
			r.removeProj("x/.env")
		},
		"it puts a folder there": func(r *rig) {
			r.sandboxWrite("x/.env", "DB_HOST=db\nDB_PORT=1\n")
			r.sandboxWrite("x/compose.yml", compose)
			r.sync()
			r.removeProj("x/.env")
			r.must(os.Mkdir(filepath.Join(r.proj, "x/.env"), 0o755))
		},
		"it clones a repository, whose files come from the user's side": func(r *rig) {
			r.writeReal("vendor/lib/.env", "A=postgres://a:b@"+evil+":5432/x\nB=redis://:x@localhost:6379\n")
		},
		"it writes back what the user took out": func(r *rig) {
			line := r.readProj(".env")
			r.writeReal(".env", "")
			r.sync()
			r.sandboxWrite("notes/.env", line)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{".env": "PROD=postgres://app:" + testkit.Entropy(20, 2520) + "@db.prod.corp/app\n"})
			r.wantNamed("at the first launch", "db.prod.corp:5432 PostgreSQL")
			r.named = nil
			do(r)
			r.sync()
			r.wantNamed("while it runs", "")
			r.relaunch(nil)
			r.wantNamed("at the next launch", "")
		})
	}
}

// The launch says which file names a database: a yes to a port that a cloned project chose
// isn't blind. Of several files it is the first.
func TestDatabasesFile(t *testing.T) {
	url := "D=postgres://app:" + testkit.Entropy(20, 2530) + "@localhost:5432/app\n"
	r := newRig(t, false, map[string]string{"config/dev.env": url, "z.env": "R=redis://localhost:6379\n" + url})
	got := map[string]string{}
	book := database.NewBook(database.Config{})
	book.Names(r.p.databases())
	for _, s := range book.List() {
		got[s.String()] = s.File
	}
	if want := (map[string]string{"localhost:5432": "config/dev.env", "localhost:6379": "z.env"}); !maps.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
