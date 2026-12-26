package fsproj

import (
	"fmt"
	"maps"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// A file that has the database's password once, and a URL that refers to it by the setting's
// name, says as much as one with the password in the URL: it goes to that server in a login
// with no question, and nowhere else. The first files are how real projects have them.
func TestReferredLoginsAreBound(t *testing.T) {
	pw := testkit.Entropy(24, 2400)
	signs := "Zq7/k" + testkit.Entropy(16, 2401) + "#P2m"
	for name, c := range map[string]struct {
		files map[string]string // PW: the password
		pw    string
		hosts []string
	}{
		"full-stack-fastapi-template": {files: map[string]string{".env": "PROJECT_NAME=\"Full Stack\"\nPOSTGRES_PASSWORD=PW\nDATABASE_URL=postgresql://postgres:${POSTGRES_PASSWORD}@db.dev.internal:5432/app\n"}},
		"its compose file": {files: map[string]string{".env": "POSTGRES_PASSWORD=PW\n",
			"compose.yml": "services:\n  backend:\n    environment:\n      DATABASE_URL: postgresql://postgres:${POSTGRES_PASSWORD:?Variable not set}@db.dev.internal:5432/app\n"}},
		"nestjs-prisma-starter": {files: map[string]string{".env": "POSTGRES_USER=prisma\nPOSTGRES_PASSWORD=PW\nDB_HOST=db.dev.internal\nDB_PORT=5432\n" +
			"DATABASE_URL=postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@${DB_HOST}:${DB_PORT}/x?schema=blog&sslmode=prefer\n"}},
		"a shell":               {files: map[string]string{"scripts/db.sh": "#!/bin/sh\nexport PGPASSWORD=\"PW\"\npsql \"postgres://app:$PGPASSWORD@db.dev.internal/x\"\n"}},
		"Python's settings":     {files: map[string]string{"alembic.ini": "[alembic]\ndb_pass = PW\nsqlalchemy.url = postgresql://app:%(db_pass)s@db.dev.internal/x\n"}},
		"Go's MySQL driver":     {files: map[string]string{".env": "MYSQL_PASSWORD=PW\nDB_DSN=app:${MYSQL_PASSWORD}@tcp(db.dev.internal:3306)/x\n"}},
		"a connection string":   {files: map[string]string{".env": "PG_PASSWORD=PW\nConnectionStrings__Db=Host=db.dev.internal;Username=app;Password=${PG_PASSWORD}\n"}},
		"a setting beside it":   {files: map[string]string{".env": "PG_PASSWORD=PW\nAPP_DB_HOST=db.dev.internal\nAPP_DB_PASSWORD=${PG_PASSWORD}\n"}},
		"signs in the password": {pw: signs, files: map[string]string{".env": "PG_PASSWORD=PW\nDATABASE_URL=postgres://app:${PG_PASSWORD}@db.dev.internal/x\n"}},
		// As with the password written in each of them.
		"two servers for one password": {hosts: []string{"a.dev.internal", "b.dev.internal"},
			files: map[string]string{".env": "PG_PASSWORD=PW\nA_URL=postgres://app:${PG_PASSWORD}@a.dev.internal/x\nB_URL=postgres://app:${PG_PASSWORD}@b.dev.internal/x\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			if c.pw == "" {
				c.pw = pw
			}
			if c.hosts == nil {
				c.hosts = []string{"db.dev.internal"}
			}
			files := map[string]string{}
			for f, text := range c.files {
				files[f] = strings.ReplaceAll(text, "PW", c.pw)
			}
			r := newRig(t, false, files)
			r.wantBound("at the first launch", c.pw, c.hosts...)
			for f := range files {
				testkit.AssertNoLeak(t, r.readProj(f), f, c.pw)
			}
			next := testkit.Entropy(24, 2402)
			for f, text := range c.files {
				r.writeReal(f, strings.ReplaceAll(text, "PW", next))
			}
			r.sync()
			r.wantBound("a new password while it runs", next, c.hosts...)
			r.relaunch(nil)
			r.wantBound("at the next launch", next, c.hosts...)
		})
	}
}

// Where the file doesn't say itself what the reference is, the login waits for the user's
// approval as before.
func TestReferredLoginsThatAsk(t *testing.T) {
	pw := testkit.Entropy(24, 2410)
	const url = "DATABASE_URL=postgres://app:${PG_PASSWORD}@db.dev.internal/x\n"
	for name, files := range map[string]map[string]string{
		"a setting of that name in another file": {".env": "PG_PASSWORD=" + pw + "\n", "web/.env": url},
		"one beside it":                          {".env.local": "PG_PASSWORD=" + pw + "\n", ".env": url},
		"two values":                             {".env": "PG_PASSWORD=" + pw + "\nPG_PASSWORD=" + testkit.Entropy(24, 2411) + "\n" + url},
		"a URL in a comment":                     {".env": "PG_PASSWORD=" + pw + "\n# " + url},
		"a host that is a variable":              {".env": "PG_PASSWORD=" + pw + "\nX=db.dev.internal\nDATABASE_URL=postgres://app:${PG_PASSWORD}@${X}/x\n"},
		"a workflow":                             {".github/workflows/ci.yml": "env:\n  PG_PASSWORD: " + pw + "\n  DATABASE_URL: postgres://app:${{ env.PG_PASSWORD }}@db.dev.internal/x\n"},
		"another section of the settings":        {"a.ini": "[mail]\npassword = " + pw + "\n[db]\nurl = postgres://app:%(password)s@db.dev.internal/x\n"},
		// It gets the variable from the .env or from the user's shell: this is the other container's.
		"a compose file's other service": {"compose.yml": "services:\n  db:\n    environment:\n      PG_PASSWORD: " + pw + "\n  app:\n    environment:\n      DATABASE_URL: postgres://app:${PG_PASSWORD}@db.dev.internal/x\n"},
		"a compose file in another directory": {".env": "PG_PASSWORD=" + pw + "\n",
			"deploy/compose.yml": "services:\n  app:\n    environment:\n      DATABASE_URL: postgres://app:${PG_PASSWORD}@db.dev.internal/x\n"},
	} {
		r := newRig(t, false, files)
		r.wantBound(name, pw)
	}
}

// A line that the sandbox wrote says nothing of a password that comes later, neither the
// one that refers to the setting nor the one that sets it. good and own are servers of the
// user's, other is the sandbox's.
func TestSandboxWritesAReference(t *testing.T) {
	const good, own, other = "db.dev.internal", "shop.dev.internal", "db.other.internal"
	old, pw := testkit.Entropy(24, 2420), testkit.Entropy(24, 2421)
	env := "PG_PASSWORD=" + old + "\nDATABASE_URL=postgres://app:${PG_PASSWORD}@" + good + "/x\nSHOP_HOST=" + own + "\n"
	const compose = "services:\n  app:\n    environment:\n      DATABASE_URL: postgres://app:${PG_PASSWORD}@" + good + "/x\n"
	for name, c := range map[string]struct {
		files   map[string]string
		sandbox func(r *rig)
		bound   []string // the password that the user puts in place of the old one
	}{
		"nothing of it": {map[string]string{".env": env}, func(r *rig) { r.sandboxWrite(".env", "LOG=1\n"+r.readProj(".env")+"PORT=3000\n") }, []string{good}},
		"nothing of it, beside a compose file": {map[string]string{".env": "PG_PASSWORD=" + old + "\n", "compose.yml": compose},
			func(r *rig) {
				r.sandboxWrite(".env", "LOG=1\n"+r.readProj(".env"))
				r.sandboxWrite("compose.yml", strings.Replace(r.readProj("compose.yml"), "  app:\n", "  app:\n    image: app\n", 1))
			}, []string{good}},
		"a URL": {map[string]string{".env": env}, func(r *rig) {
			r.sandboxWrite(".env", r.readProj(".env")+"X=postgres://app:${PG_PASSWORD}@"+other+"/x\n")
		}, nil},
		"a URL in a file of its own": {map[string]string{".env": env}, func(r *rig) { r.sandboxWrite("x.env", "PG_PASSWORD=\nX=postgres://app:${PG_PASSWORD}@"+other+"/x\n") }, nil},
		"a URL with another server of the user's": {map[string]string{".env": env}, func(r *rig) {
			r.sandboxWrite(".env", r.readProj(".env")+"X=postgres://app:${PG_PASSWORD}@${SHOP_HOST}/x\n")
		}, nil},
		"the server in the URL": {map[string]string{".env": env}, func(r *rig) {
			r.sandboxWrite(".env", regexp.MustCompile(`@[^/]+/x`).ReplaceAllString(r.readProj(".env"), "@"+own+"/x"))
		}, nil},
		"a URL in a comment": {map[string]string{".env": env}, func(r *rig) {
			r.sandboxWrite(".env", r.readProj(".env")+"# X=postgres://app:${PG_PASSWORD}@"+own+"/x\n")
		}, nil},
		"another setting's name in the URL": {map[string]string{".env": strings.Replace(env, "${PG_PASSWORD}", "${DB_PASSWORD}", 1)}, func(r *rig) {
			r.sandboxWrite(".env", strings.Replace(r.readProj(".env"), "${DB_PASSWORD}", "${PG_PASSWORD}", 1))
		}, nil},
		"the setting's name": {map[string]string{".env": strings.Replace(env, "PG_PASSWORD=", "MAIL_PASSWORD=", 1)}, func(r *rig) {
			r.sandboxWrite(".env", strings.Replace(r.readProj(".env"), "MAIL_PASSWORD=", "PG_PASSWORD=", 1))
		}, nil},
		"a setting that refers to it": {map[string]string{".env": env}, func(r *rig) { r.sandboxWrite(".env", r.readProj(".env")+"SHOP_PASSWORD=${PG_PASSWORD}\n") }, nil},
		"a compose file": {map[string]string{".env": "PG_PASSWORD=" + old + "\nSHOP_HOST=" + own + "\n"}, func(r *rig) {
			r.sandboxWrite("compose.yml", strings.Replace(compose, good, "${SHOP_HOST}", 1))
		}, nil},
		"the setting in the .env of a compose file": {map[string]string{".env": "MAIL_PASSWORD=" + old + "\n", "compose.yml": compose}, func(r *rig) {
			r.sandboxWrite(".env", strings.Replace(r.readProj(".env"), "MAIL_PASSWORD=", "PG_PASSWORD=", 1))
		}, nil},
	} {
		for _, next := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, next launch %v", name, next), func(t *testing.T) {
				r := newRig(t, false, c.files)
				before := r.files(r.real)
				c.sandbox(r)
				if after := r.files(r.real); maps.Equal(before, after) || !strings.Contains(after[".env"], old) {
					t.Fatalf("what the sandbox wrote didn't reach the real files: %q", after)
				}
				step := r.sync
				if next {
					step = func() { r.relaunch(nil) }
				}
				step()
				for f := range r.files(r.real) {
					if text := r.readReal(f); strings.Contains(text, old) {
						r.writeReal(f, strings.ReplaceAll(text, old, pw))
					}
				}
				for _, when := range []string{"with the user's password", "at the next launch"} {
					step()
					r.wantBound(when, pw, c.bound...)
					step = func() { r.relaunch(nil) }
				}
			})
		}
	}
}

// What the sandbox writes gives no password that it has the marker of to anybody, by a
// reference as little as by the marker itself.
func TestSandboxBindsNoLoginByReference(t *testing.T) {
	const good, own = "db.dev.internal", "shop.dev.internal"
	pw, mail := testkit.Entropy(24, 2430), testkit.Entropy(24, 2431)
	r := newRig(t, false, map[string]string{".env": "PG_PASSWORD=" + pw + "\nMAIL_PASSWORD=" + mail + "\nSHOP_HOST=" + own + "\nDATABASE_URL=postgres://app:${PG_PASSWORD}@" + good + "/x\n"})
	r.sandboxWrite(".env", r.readProj(".env")+"X=postgres://app:${MAIL_PASSWORD}@"+good+"/x\nY=postgres://app:${PG_PASSWORD}@"+own+"/x\n")
	for _, when := range []string{"in the same session", "at the next launch", "at the one after"} {
		r.wantBound(when, pw, good)
		r.wantBound(when, mail)
		r.relaunch(nil)
	}
}
