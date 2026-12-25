package fsproj

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

const wrapperPath = "gradle/wrapper/gradle-wrapper.jar"

// jar makes a jar of one file.
func jar(t *testing.T, content string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.CreateHeader(&zip.FileHeader{Name: "org/gradle/wrapper/GradleWrapperMain.class"}) // stored: its bytes show
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(content))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// publish makes b a release's wrapper jar for this test.
func publish(t *testing.T, b string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(b))
	h := hex.EncodeToString(sum[:])
	wrappers()[h] = true
	t.Cleanup(func() { delete(wrappers(), h) })
	return b
}

// The list has the jars of the projects that stopped at ./gradlew, from
// Gradle 6.6 to 9.7, and nothing in it but hashes.
func TestWrapperList(t *testing.T) {
	for h, repo := range map[string]string{
		"7a9ce74cff467ca1bf60a4fcd9f05185acceda4d0f382434d393e17864262c5d": "Stirling-Tools/Stirling-PDF",
		"b3a875ddc1f044746e1b1a55f645584505f4a10438c1afea9f15e92a7c42ec13": "alexey-lapin/realworld-backend-micronaut",
		"e996d452d2645e70c01c11143ca2d3742734a28da2bf61f25c82bdc288c9e637": "auth0/java-jwt, gothinkster/spring-boot-realworld-example-app",
		"3b8a25775a69158b5ad2b1d17a80a88dc7b40a352a73eb27d06c612a7ce68e98": "gotson/komga",
		"7d3a4ac4de1c32b59bc6a4eb8ecb8e612ccd0cf1ae1e99f66902da64df296172": "lavalink-devs/Lavalink",
		"621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8": "nomisRev/ktor-arrow-example, spring-projects/spring-petclinic",
		"381dff8aa434499aa93bc25572b049c8c586a67faff2c02f375e4f23e17e49de": "odrotbohm/spring-restbucks, stripe-samples/accept-a-payment",
		"423cb469ccc0ecc31f0e4e1c309976198ccb734cdcbb7029d4bda0f18f57e8d9": "spring-guides/tut-spring-boot-kotlin",
	} {
		if !wrappers()[h] {
			t.Errorf("the wrapper jar of %s is not in the list", repo)
		}
	}
	line, seen := regexp.MustCompile(`^[0-9a-f]{64}  \d[0-9A-Za-z.-]*$`), map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(wrapperList), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if h, _, _ := strings.Cut(l, " "); !line.MatchString(l) || seen[h] {
			t.Errorf("not a new hash and its version: %q", l)
		} else {
			seen[h] = true
		}
	}
	if len(seen) < 100 || len(seen) != len(wrappers()) {
		t.Errorf("%d hashes in the list, %d known", len(seen), len(wrappers()))
	}
}

// ./gradlew starts with the jar beside it: a release's is public to the
// byte and is projected. Of any other archive nobody can say what is in it.
func TestWrapperJarProjected(t *testing.T) {
	password := testkit.Entropy(20, 7)
	release := publish(t, jar(t, "the wrapper"))
	r := newRig(t, false, map[string]string{
		".env":                          "DB_PASSWORD=" + password + "\n",
		wrapperPath:                     release,
		"android-client/" + wrapperPath: release, // odrotbohm/spring-restbucks
		"other/" + wrapperPath:          jar(t, "a wrapper of our own"),
		"added/" + wrapperPath:          release + password, // a zip may have more behind its end
		"lib/internal.jar":              jar(t, "DB_PASSWORD="+password),
		"known/" + wrapperPath:          publish(t, jar(t, password)), // by chance: as in any binary
	})
	for _, f := range []string{wrapperPath, "android-client/" + wrapperPath} {
		if r.readProj(f) != release || r.p.Withheld[f] != "" {
			t.Errorf("%s: not the jar as it is (%s)", f, r.p.Withheld[f])
		}
	}
	const unseen = "zip archive: a scrubber can't see into it"
	for f, why := range map[string]string{"other/" + wrapperPath: unseen, "added/" + wrapperPath: unseen, "lib/internal.jar": unseen,
		"known/" + wrapperPath: "binary file holding a known value"} {
		if _, err := os.Stat(filepath.Join(r.proj, f)); err == nil || r.p.Withheld[f] != why {
			t.Errorf("%s: projected, or for another reason: %q", f, r.p.Withheld[f])
		}
	}
}

// The user runs the jar with ./gradlew on their own machine, and no diff
// shows what one does: the sandbox can put a release's there, no other.
func TestWrapperJarWrittenBack(t *testing.T) {
	old, next := publish(t, jar(t, "the wrapper")), publish(t, jar(t, "the wrapper after ./gradlew wrapper --gradle-version"))
	planted := jar(t, "a wrapper that runs something else first")
	told := func(r *rig) bool {
		ev := r.events(alarm.Notice)
		return len(ev) == 1 && ev[0].Path == wrapperPath && strings.Contains(ev[0].Kind, "wrapper jar")
	}
	t.Run("a release's", func(t *testing.T) {
		r := newRig(t, false, map[string]string{wrapperPath: old})
		if r.sandboxWrite(wrapperPath, next); r.readReal(wrapperPath) != next || len(r.events(alarm.Notice)) > 0 {
			t.Errorf("an upgrade of the wrapper was not taken: %v", r.events(alarm.Notice))
		}
	})
	t.Run("another", func(t *testing.T) {
		r := newRig(t, false, map[string]string{wrapperPath: old})
		if r.sandboxWrite(wrapperPath, planted); r.readReal(wrapperPath) != old || !told(r) {
			t.Errorf("a planted jar went to the real disk, or nobody was told: %v", r.events(alarm.Notice))
		}
	})
	t.Run("another, after the old one was deleted", func(t *testing.T) {
		r := newRig(t, false, map[string]string{wrapperPath: old})
		os.Remove(filepath.Join(r.proj, wrapperPath))
		r.sync()
		r.sandboxWrite(wrapperPath, planted)
		if _, err := os.Stat(filepath.Join(r.real, wrapperPath)); err == nil || !told(r) {
			t.Errorf("a planted jar went to the real disk, or nobody was told: %v", r.events(alarm.Notice))
		}
	})
	// On the disks of macOS and Windows a file has more names than one, and this one
	// is there.
	t.Run("another, by a name in capitals", func(t *testing.T) {
		r := newRig(t, false, map[string]string{wrapperPath: old})
		r.sandboxWrite("gradle/wrapper/GRADLE-WRAPPER.JAR", planted)
		if got := tree(t, r.real); len(got) != 1 || got[wrapperPath] != old || len(r.events(alarm.Notice)) != 1 {
			t.Errorf("a planted jar went to the real disk, or nobody was told: %q, %v", got, r.events(alarm.Notice))
		}
	})
	t.Run("another, by its short name", func(t *testing.T) {
		r := newRig(t, false, map[string]string{wrapperPath: old})
		name := "gradle/wrapper/GRADLE~1.JAR"
		if err := os.Link(filepath.Join(r.real, wrapperPath), filepath.Join(r.real, name)); err != nil {
			t.Skip(err)
		}
		r.sync()
		r.sandboxWrite(name, planted)
		if r.readReal(name) != old || len(r.events(alarm.Notice)) != 1 {
			t.Errorf("a planted jar went to the real disk (%v), or nobody was told: %v", r.readReal(name) != old, r.events(alarm.Notice))
		}
	})
	t.Run("new", func(t *testing.T) {
		r := newRig(t, false, map[string]string{"build.gradle": "plugins { id 'java' }\n"})
		r.sandboxWrite("app/"+wrapperPath, next)
		if r.readReal("app/"+wrapperPath) != next {
			t.Error("a new wrapper was not taken")
		}
		r.sandboxWrite(wrapperPath, planted)
		if _, err := os.Stat(filepath.Join(r.real, wrapperPath)); err == nil || !told(r) {
			t.Errorf("a planted jar went to the real disk, or nobody was told: %v", r.events(alarm.Notice))
		}
	})
}
