package detect

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// PgBouncer's list of users, as its documentation and its own tests write
// it. The values are made up.
func TestPgBouncerUserList(t *testing.T) {
	b64 := func(n int, seed uint64) string {
		return base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(n, seed)))
	}
	sum := md5.Sum([]byte("made up"))
	pw, hash := testkit.Entropy(12, 1701), "md5"+hex.EncodeToString(sum[:])
	scram := "SCRAM-SHA-256$4096:" + b64(16, 1702) + "$" + b64(32, 1703) + ":" + b64(32, 1704)
	const p, h = "<password>", "<passwordhash>"
	for _, tc := range []struct{ name, text, want string }{
		{"plain", `"marko" "` + pw + `"`, `"marko" "` + p + `"`},
		{"a word", `"marko" "sunshine"`, `"marko" "` + p + `"`},
		{"short", `"puser1" "foo"`, `"puser1" "` + p + `"`},
		{"MD5", `"muser1" "` + hash + `"`, `"muser1" "` + h + `"`},
		{"SCRAM", `"scramuser1" "` + scram + `"`, `"scramuser1" "` + h + `"`},
		{"quotes in both", `"the ""app""" "` + pw + `""x"`, `"the ""app""" "` + p + `"`},
		{"spaces and a colon", `"app" "two words: ` + pw + `"`, `"app" "` + p + `"`},
		{"tabs, and more on the line", "\t\"app\"\t\"" + pw + "\" \"\" \"note\"", "\t\"app\"\t\"" + p + "\" \"\" \"note\""},
		{"no space between", `"app""` + pw + `"`, `"app""` + p + `"`}, // PgBouncer refuses it, and it is a password all the same
		{"commented out", `;"old" "` + pw + `"`, `;"old" "` + p + `"`},
		{"commented out, with a space", `; "old" "` + pw + `"`, `; "old" "` + p + `"`},
		{"it starts like a variable", `"app" "$` + pw + `"`, `"app" "` + p + `"`},
		{"a comment", `;the following pairs of passwords are "foo" and "bar"`, `;the following pairs of passwords are "foo" and "bar"`},
		{"no password", `"maxedout" ""`, `"maxedout" ""`},
		{"no password, and more", `"maxedout" "" "note"`, `"maxedout" "" "note"`},
		{"a default credential", `"postgres" "postgres"`, `"postgres" "postgres"`},
		{"a variable", `"app" "${DB_PASSWORD}"`, `"app" "${DB_PASSWORD}"`},
		// Other secret files hold these.
		{"JSON", `  "project_id": "shop-prod",`, `  "project_id": "shop-prod",`},
		{"a list", `  "read", "write",`, `  "read", "write",`},
		{"Go", `"root:" + secret + "@tcp(db:3306)/x"`, `"root:" + secret + "@tcp(db:3306)/x"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text, want := "\"first\" \"\"\r\n\n"+tc.text+"\r\n\"last\" \"\"\n", "\"first\" \"\"\r\n\n"+tc.want+"\r\n\"last\" \"\"\n"
			res, _ := redactFresh(t, Config{}, text, ProfileSecretHeavy)
			if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); got != want {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
			// Two quoted words on a line are anything in another file.
			if tc.name == "a word" {
				expectKept(t, testkit.Works, Config{}, text, ProfileDefault)
			}
		})
	}
}

// A word of a secret file is a known value everywhere. The password of an
// example list is one that the program's own code has.
func TestPgBouncerUserListExample(t *testing.T) {
	e, _ := newEngine(t, Config{})
	res, err := e.Redact("\"pgbouncer\" \"fake\"\n\"app\" \"sunshine\"\n", ProfileSecretHeavy, store.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); got != "\"pgbouncer\" \"<password>\"\n\"app\" \"<password>\"\n" {
		t.Errorf("the list: got %s", got)
	}
	res, err = e.Redact("if (!client->db->fake) login(\"sunshine\");\n", ProfileDefault, store.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	if got := marker.Pattern.ReplaceAllString(res.Text, "<$1>"); got != "if (!client->db->fake) login(\"<password>\");\n" {
		t.Errorf("the code: got %s", got)
	}
}
