package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/audit"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/vendor"
)

// A project with tests, started as the binary starts it. The agent reads the test's data
// as it stands, and it goes to the model so: no stand-in, no alarm. The program's own
// settings are hidden as before. The user is told once, on the console and in the audit
// trail. A store from before, in which the test's password is a known value, is read by
// today's rule. In paranoid mode all of it is hidden, the approved path too.
func TestTestFilesThroughApp(t *testing.T) {
	const fixture, settings, seeded, old = "Xk9mQ2pLw7Zt", "Rr8wQ1zzKp4v", "Hh3kT9vvBn2c", "Jj7dW4ssLm8q"
	const rustOld, rustOwn = "Ww5cV8ggNd2r", "Zr8-kPq2-Wm5x-Tn9v" // in a Rust file: its tests' and the program's, both in the old store
	for _, mode := range []gateway.Mode{gateway.ModeDefault, gateway.ModeParanoid} {
		var keyMarker, auditPath string
		var fc *fsproj.Config
		bus := alarm.New(alarm.Config{FreezeAfter: 100})
		r := startAppWith(t, func(cfg *Config, _ *Listeners) {
			pol, err := gateway.ParsePolicy(gateway.PolicyConfig{Mode: mode, Unredacted: []string{"demo/seeds/"}})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Policy, cfg.Alarms = pol, bus
			auditPath = filepath.Join(filepath.Dir(cfg.StorePath), "audit.ndjson")
			cfg.AuditPath = auditPath
			dir := t.TempDir()
			fc = &fsproj.Config{Real: filepath.Join(dir, "real"), Proj: filepath.Join(dir, "proj"), State: filepath.Join(dir, "state")}
			for f, c := range map[string]string{
				"tests/test_login.py":  "password = \"" + fixture + "\"\nold = \"" + old + "\"\nshared = \"" + settings + "\"\n",
				"app/settings.yml":     "db:\n  password: " + settings + "\n",
				"demo/seeds/users.sql": "-- password = \"" + seeded + "\"\n",
				"src/auth.rs":          "const API_PASSWORD: &str = \"" + rustOwn + "\";\n\n#[cfg(test)]\nmod tests {\n    fn logs_in() {\n        let password = \"" + rustOld + "\";\n    }\n}\n",
			} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(fc.Real, f)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(fc.Real, f), []byte(c), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for _, d := range []string{fc.Proj, fc.State} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cfg.Files = fc
			st, err := store.Open(cfg.StorePath, cfg.StoreKey, "c1")
			if err != nil {
				t.Fatal(err)
			}
			keyMarker, _ = vendor.BindKey(st, "anthropic", "real-key")
			// What a run before this rule left in the store.
			if _, err := st.Register(old, marker.Password, store.Origin{Source: store.SourceFile, Ref: "tests/test_login.py", Rule: "assignment"}); err != nil {
				t.Fatal(err)
			}
			for _, v := range []string{rustOld, rustOwn} {
				if _, err := st.Register(v, marker.Password, store.Origin{Source: store.SourceFile, Ref: "src/auth.rs", Rule: "assignment"}); err != nil {
					t.Fatal(err)
				}
			}
			st.Flush()
		})
		said := "the test logs in with " + fixture + " and " + old + " and " + rustOld + ", the seeds with " + seeded + ", the program with " + settings
		if code := r.ask(t, keyMarker, said); code != 200 {
			t.Fatalf("%s: status %d", mode, code)
		}
		read := func(f string) string {
			b, err := os.ReadFile(filepath.Join(fc.Proj, f))
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		shown := mode == gateway.ModeDefault
		test, sent := read("tests/test_login.py"), r.bodies()
		if rs := read("src/auth.rs"); strings.Contains(rs, rustOld) != shown || strings.Contains(sent, rustOld) != shown || strings.Contains(rs, rustOwn) {
			t.Errorf("%s: the Rust file reads %q, sent %q", mode, rs, sent)
		}
		for _, v := range []string{fixture, old} {
			if strings.Contains(test, v) != shown {
				t.Errorf("%s: the test file shows %s: %v", mode, v, !shown)
			}
			if strings.Contains(sent, v) != shown {
				t.Errorf("%s: the model gets %s: %v", mode, v, !shown)
			}
		}
		if strings.Contains(read("demo/seeds/users.sql"), seeded) != shown || strings.Contains(sent, seeded) != shown {
			t.Errorf("%s: the approved file or the model shows its value: %v", mode, !shown)
		}
		if strings.Contains(test, settings) || strings.Contains(read("app/settings.yml"), settings) || strings.Contains(sent, settings) {
			t.Errorf("%s: the program's password shows: %q, sent %q", mode, test, sent)
		}
		var notices, alarms []alarm.Event
		for _, e := range bus.Recent(0) {
			if e.Severity == alarm.Notice && e.Face == "files" && strings.Contains(e.Kind, "as it is") || strings.Contains(e.Kind, "as they are") {
				notices = append(notices, e)
			} else if e.Severity == alarm.Alarm {
				alarms = append(alarms, e)
			}
		}
		r.stop(t)
		_, es := readAudit(t, auditPath)
		told := 0
		for _, e := range es {
			if e.Event == audit.ShownAsIs && e.Entry == "tests:1/approved:1" {
				told++
			}
		}
		if shown {
			if len(notices) != 1 || notices[0].Detail != "1 test files, 1 files by your approval" || !strings.Contains(notices[0].Kind, "test files are shown to the agent as they are") || told != 1 {
				t.Errorf("default: the user is told %+v, and %d times in the trail", notices, told)
			}
			if len(alarms) != 1 { // the program's password in the conversation
				t.Errorf("default: alarms %+v", alarms)
			}
		} else if len(notices) != 1 || !strings.Contains(notices[0].Kind, "paranoid mode shows no file as it is") || told != 0 {
			t.Errorf("paranoid: the user is told %+v, and %d times in the trail", notices, told)
		}
	}
}

// A path in the policy that means nothing stops the start: it is not read as something
// else.
func TestPolicyUnredactedIsChecked(t *testing.T) {
	pol, err := gateway.ParsePolicy(gateway.PolicyConfig{Unredacted: []string{"!node_modules"}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := Config{Policy: pol, Files: &fsproj.Config{Real: dir, Proj: dir, State: dir}}
	if _, err := unredacted(cfg, false); err == nil || !strings.Contains(err.Error(), "unredacted") {
		t.Errorf("unredacted: %v", err)
	}
	if u, err := unredacted(cfg, true); u != nil || err != nil {
		t.Errorf("paranoid: %v, %v", u, err)
	}
	cfg.Files = nil
	if u, err := unredacted(cfg, false); u != nil || err != nil {
		t.Errorf("without a workspace: %v, %v", u, err)
	}
}
