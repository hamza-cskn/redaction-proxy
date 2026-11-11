package gitpack

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// What a scanner sees of a push through Scan: every place of a history
// where a value can sit must come out whole in some object's content.
// Packs are git's own.

func behaviorLines(n int, at int, extra string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "line %d of a long file that compresses into deltas\n", i)
		if i == at {
			b.WriteString(extra)
		}
	}
	return b.String()
}

func behaviorNoise(n int, seed uint64) []byte {
	b := make([]byte, n)
	x := seed*0x9E3779B97F4A7C15 + 1
	for i := range b {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = byte(x)
	}
	return b
}

// behaviorSeen reports whether some object of pack holds needle whole.
func behaviorSeen(t *testing.T, pack []byte, needle string) (seen, partial bool) {
	t.Helper()
	err := Scan(bytes.NewReader(pack), Limits{}, func(o Object) error {
		seen = seen || bytes.Contains(o.Data, []byte(needle))
		partial = partial || o.Partial
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return seen, partial
}

func TestBehaviorScanSeesEveryPlace(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	needle := func(i uint64) string { return "NEEDLE" + testkit.Entropy(30, 8800+i) }
	write := func(name string, data []byte) { os.WriteFile(filepath.Join(dir, name), data, 0o644) }

	git(t, dir, nil, "init", "-q", "-b", "main")
	write("big.txt", []byte(behaviorLines(2000, -1, "")))
	write("old.env", []byte("TOKEN="+needle(1)+"\n"))
	git(t, dir, nil, "add", ".")
	git(t, dir, nil, "commit", "-qm", "first")

	os.Remove(filepath.Join(dir, "old.env"))
	write("big.txt", []byte(behaviorLines(2000, 1000, "token: "+needle(2)+"\n")))
	bin := behaviorNoise(1<<20, 3)
	copy(bin[500_000:], needle(3))
	write("model.bin", bin)
	write(needle(4)+".txt", []byte("named\n"))
	git(t, dir, nil, "add", "-A")
	git(t, dir, nil, "commit", "-qm", "second\n\nwith "+needle(5))
	git(t, dir, nil, "tag", "-a", "v1", "-m", "release "+needle(6))
	git(t, dir, nil, "commit", "-q", "--allow-empty", "--author", needle(7)+" <a@example.org>", "-m", "third")
	git(t, dir, nil, "repack", "-adq", "--depth=50", "--window=50") // so pack-objects reuses deltas
	pack := git(t, dir, nil, "pack-objects", "--stdout", "--all", "--delta-base-offset")

	for i, name := range []string{"a file deleted by a later commit", "a blob stored as a delta", "a large binary file",
		"a file name (a tree)", "a commit message", "a tag annotation", "an author name"} {
		t.Run(name, func(t *testing.T) {
			seen, _ := behaviorSeen(t, pack, needle(uint64(i+1)))
			testkit.Check(t, testkit.Works, seen, "no object of the pack holds the value whole")
		})
	}
}

// A push's pack is thin: a delta may build on an object only the remote
// has, and then Scan hands on the bytes the delta inserts. A value that
// starts in the remote's copy and ends in the inserted bytes is never seen
// whole.
//
// Debatable: the remote had the first part already, and a value can always
// leave in two pushes of one half each. Recorded because the scan of a push
// looks complete and is not.
func TestBehaviorScanThinDeltaSplitsAValue(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	value := "NEEDLE" + testkit.Entropy(34, 8810)
	os.WriteFile(filepath.Join(dir, "big.txt"), []byte(behaviorLines(2000, 1000, "token: "+value[:24]+"\n")), 0o644)
	git(t, dir, nil, "init", "-q", "-b", "main")
	git(t, dir, nil, "add", ".")
	git(t, dir, nil, "commit", "-qm", "first: the remote has this")
	os.WriteFile(filepath.Join(dir, "big.txt"), []byte(behaviorLines(2000, 1000, "token: "+value+"\n")), 0o644)
	git(t, dir, nil, "commit", "-qam", "second: this is pushed")
	pack := git(t, dir, []byte("HEAD\n^HEAD~1\n"), "pack-objects", "--stdout", "--thin", "--revs")
	seen, partial := behaviorSeen(t, pack, value)
	if !partial {
		t.Skip("git did not produce a thin delta for this history")
	}
	testkit.Check(t, testkit.Leak, seen, "the value's first 24 characters are in the remote's base, the rest in the delta: no object holds it whole")
}

// Ref names travel before the pack, in the commands: ReceivePackData cuts
// them off, so whoever scans a push must look at the whole body too (the
// gateway does, see internal/egress).
func TestBehaviorRefNamesAreOutsideThePack(t *testing.T) {
	name := "refs/heads/tmp-" + testkit.Entropy(30, 8820)
	cmd := strings.Repeat("0", 40) + " " + strings.Repeat("1", 40) + " " + name + "\x00report-status\n"
	body := fmt.Sprintf("%04x%s0000", len(cmd)+4, cmd) + string(packOf([]byte("content\n")))
	pack, err := ReceivePackData([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	seen, _ := behaviorSeen(t, pack, name)
	if seen || bytes.Contains(pack, []byte(name)) {
		t.Fatal("a ref name inside the pack data")
	}
}
