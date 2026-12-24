package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The ship of Theseus: the same characters are a secret in one place and nothing in the
// next, and they alone don't say which (docs/live-projects.md, "Theseus'un gemisi
// boşluğu"). Each way to tell them apart gives something up. What is given up today
// stands here with its mark, both sides of it.
func TestShipOfTheseus(t *testing.T) {
	// dani-garcia/vaultwarden: the password of the database that its tests use is a part of
	// the project's name, and nothing builds any more. Were a word not looked for inside
	// longer ones, it would be in clear in the second line.
	t.Run("a password that is a word", func(t *testing.T) {
		for _, c := range []struct {
			text string
			hide bool
			gap  testkit.Gap
		}{
			{"name = \"vaultwarden\"", false, testkit.FalsePositive},
			{"mywarden1", true, testkit.Works},
			{"--password warden", true, testkit.Works},
		} {
			e, st := newEngine(t, Config{})
			st.Register("warden", marker.Password, store.Origin{Source: store.SourceFile})
			got, _ := e.MaskKnown(c.text)
			testkit.Check(t, c.gap, (got != c.text) == c.hide, "%q becomes %q", c.text, got)
		}
	})
	// A public address that may as well be a version (8.1.4.1), with no word beside it that
	// says which: a version must not stop a download, so an address like it is in clear
	// where only known values are looked for.
	t.Run("an address that may be a version", func(t *testing.T) {
		for _, c := range []struct {
			line, then string
			hide       bool
			gap        testkit.Gap
		}{
			{"# (activestorage 8.1.4.1)\n", "activestorage-8.1.4.1.gem", false, testkit.Works},
			{"we moved to 5.9.12.7 last week\n", `{"machine":"5.9.12.7"}`, true, testkit.Leak},
			{"host = 5.9.12.7\n", `{"machine":"5.9.12.7"}`, true, testkit.Works},
		} {
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile("notes.txt", c.line, ProfileDefault, store.Origin{Source: store.SourceFile})
			if err != nil {
				t.Fatal(err)
			}
			got, _ := e.MaskKnown(c.then)
			testkit.Check(t, c.gap, (got != c.then) == c.hide, "after %q, %q becomes %q", strings.TrimSpace(res.Text), c.then, got)
		}
	})
}
