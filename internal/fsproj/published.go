package fsproj

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
	"sync"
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
	for _, l := range strings.Split(strings.TrimSpace(wrapperList), "\n") {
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
