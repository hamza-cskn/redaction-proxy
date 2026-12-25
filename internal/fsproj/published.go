package fsproj

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"os"
	"path"
	"strings"
	"sync"

	"redactproxy/internal/anycase"
)

// wrapperJar is what ./gradlew starts Gradle with: the one archive that
// projects keep in git by rule, and without it nothing of them is built.
const wrapperJar = "gradle-wrapper.jar"

// wrapperList is the wrapper jar of every Gradle version, by the SHA-256
// that gradle.org publishes. One newer than the list is an archive like any
// other until the list is refreshed.
//
//go:generate ../../tools/gradle/update.sh
//go:embed gradle-wrappers.txt
var wrapperList string

var wrappers = sync.OnceValue(func() map[string]bool {
	known := map[string]bool{}
	for l := range strings.SplitSeq(strings.TrimSpace(wrapperList), "\n") {
		if h, _, _ := strings.Cut(l, " "); h != "#" {
			known[h] = true
		}
	}
	return known
})

// published reports whether b is a wrapper jar as Gradle published it: what
// is in it is public, and says nothing about the user.
func published(b []byte) bool {
	sum := sha256.Sum256(b)
	return wrappers()[hex.EncodeToString(sum[:])]
}

// WrapperJar and PublishedWrapper are for gitexec: git writes such a jar too.
const WrapperJar = wrapperJar

func PublishedWrapper(b []byte) bool { return published(b) }

// isWrapper reports whether a write to the real path goes into the jar that
// ./gradlew runs: by its name, or because the disk takes the name for that of
// the jar beside it (a short name of Windows').
func (p *Projector) isWrapper(real string) bool {
	if anycase.Is(path.Base(real), wrapperJar) {
		return true
	}
	fi, err := p.real.Lstat(real)
	if err != nil {
		return false
	}
	jar, err := p.real.Lstat(path.Join(path.Dir(real), wrapperJar))
	return err == nil && os.SameFile(fi, jar)
}
