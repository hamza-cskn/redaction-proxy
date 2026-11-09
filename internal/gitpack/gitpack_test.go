package gitpack

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// git runs the real git in dir; packs built by git itself are the fixtures.
func git(t *testing.T, dir string, stdin []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir, "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return out
}

func needGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

// repo makes a repository with two commits of a large file that differ
// slightly, so git stores the second as a delta.
func repo(t *testing.T) (dir string, big2 string) {
	dir = t.TempDir()
	git(t, dir, nil, "init", "-q")
	var b strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&b, "line %d of a long file that compresses into deltas\n", i)
	}
	big := b.String()
	os.WriteFile(filepath.Join(dir, "big.txt"), []byte(big), 0o644)
	os.WriteFile(filepath.Join(dir, "small.txt"), []byte("hello\n"), 0o644)
	git(t, dir, nil, "add", ".")
	git(t, dir, nil, "commit", "-qm", "first")
	big2 = strings.Replace(big, "line 1000 of", "line 1000 (changed: NEEDLE-in-a-delta) of", 1)
	os.WriteFile(filepath.Join(dir, "big.txt"), []byte(big2), 0o644)
	git(t, dir, nil, "commit", "-qam", "second")
	return dir, big2
}

// collect parses pack and returns each object's content by its git ID.
func collect(t *testing.T, pack []byte) (map[string]Object, error) {
	t.Helper()
	out := map[string]Object{}
	err := Scan(bytes.NewReader(pack), Limits{}, func(o Object) error {
		h := sha1.New()
		fmt.Fprintf(h, "%s %d\x00", o.Type, len(o.Data))
		h.Write(o.Data)
		out[fmt.Sprintf("%x", h.Sum(nil))] = o
		return nil
	})
	return out, err
}

func TestScanResolvesDeltas(t *testing.T) {
	needGit(t)
	dir, big2 := repo(t)
	revs := git(t, dir, nil, "rev-list", "--objects", "--all")
	var ids []string
	for _, l := range strings.Split(strings.TrimSpace(string(revs)), "\n") {
		ids = append(ids, strings.Fields(l)[0])
	}
	pack := git(t, dir, []byte(strings.Join(ids, "\n")+"\n"), "pack-objects", "--stdout", "--delta-base-offset")
	if !bytes.Contains(git(t, dir, pack, "index-pack", "--stdin", "-v", "--fix-thin"), []byte("pack")) {
		t.Log("index-pack output unexpected")
	}
	objs, err := collect(t, pack)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != len(ids) {
		t.Fatalf("parsed %d objects, git has %d", len(objs), len(ids))
	}
	for _, id := range ids {
		o, ok := objs[id]
		if !ok || o.Partial {
			t.Fatalf("object %s missing or partial", id)
		}
		want := git(t, dir, nil, "cat-file", "-p", id)
		if o.Type == "blob" && !bytes.Equal(o.Data, want) {
			t.Fatalf("blob %s differs", id)
		}
	}
	found := false
	for _, o := range objs {
		if string(o.Data) == big2 {
			found = true
		}
	}
	if !found {
		t.Fatal("the changed file (stored as a delta) was not reconstructed")
	}
	// The same with REF_DELTA bases instead of offsets.
	refPack := git(t, dir, []byte(strings.Join(ids, "\n")+"\n"), "pack-objects", "--stdout")
	if objs2, err := collect(t, refPack); err != nil || len(objs2) != len(ids) {
		t.Fatalf("ref-delta pack: %d objects, %v", len(objs2), err)
	}
}

// A push sends a thin pack: deltas may refer to objects only the remote has.
// Their inserted bytes are still scanned.
func TestThinPack(t *testing.T) {
	needGit(t)
	dir, _ := repo(t)
	pack := git(t, dir, []byte("HEAD\n^HEAD~1\n"), "pack-objects", "--stdout", "--thin", "--revs")
	var partial []Object
	err := Scan(bytes.NewReader(pack), Limits{}, func(o Object) error {
		if o.Partial {
			partial = append(partial, o)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(partial) == 0 {
		t.Skip("git did not produce a thin delta for this history")
	}
	hit := false
	for _, o := range partial {
		if bytes.Contains(o.Data, []byte("NEEDLE-in-a-delta")) {
			hit = true
		}
	}
	if !hit {
		t.Fatal("the bytes a thin delta inserts were not passed on for scanning")
	}
}

func TestReceivePackBody(t *testing.T) {
	cmd := "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/main\x00report-status side-band-64k\n"
	pkt := fmt.Sprintf("%04x%s0000", len(cmd)+4, cmd)
	pack, err := ReceivePackData([]byte(pkt + "PACKrest"))
	if err != nil || string(pack) != "PACKrest" {
		t.Fatalf("got %q %v", pack, err)
	}
	if pack, err := ReceivePackData([]byte(pkt)); err != nil || len(pack) != 0 {
		t.Fatalf("delete-only push: %q %v", pack, err)
	}
	for _, bad := range []string{"", "00", "zzzz", "0005", "0010abc"} {
		if _, err := ReceivePackData([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// packOf builds a pack by hand: objects of type blob with the given data.
func packOf(blobs ...[]byte) []byte {
	var b bytes.Buffer
	b.WriteString("PACK")
	binary.Write(&b, binary.BigEndian, uint32(2))
	binary.Write(&b, binary.BigEndian, uint32(len(blobs)))
	for _, d := range blobs {
		writeObject(&b, 3, d)
	}
	sum := sha1.Sum(b.Bytes())
	b.Write(sum[:])
	return b.Bytes()
}

func TestLimits(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 1<<20)
	pack := packOf(big, big, big)
	for name, lim := range map[string]Limits{
		"objects":    {Objects: 2},
		"total":      {Total: 2 << 20},
		"per object": {Object: 1 << 19},
	} {
		if err := Scan(bytes.NewReader(pack), lim, func(Object) error { return nil }); err == nil {
			t.Errorf("%s limit not enforced", name)
		}
	}
	if err := Scan(bytes.NewReader(pack), Limits{}, func(Object) error { return nil }); err != nil {
		t.Fatalf("within default limits: %v", err)
	}
}

func TestMalformedPacks(t *testing.T) {
	good := packOf([]byte("hello"), []byte("world"))
	corrupt := bytes.Clone(good)
	corrupt[len(corrupt)-1] ^= 0xff
	for name, p := range map[string][]byte{
		"empty":          nil,
		"not a pack":     []byte("PACX\x00\x00\x00\x02\x00\x00\x00\x01"),
		"version 9":      append([]byte("PACK\x00\x00\x00\x09"), good[8:]...),
		"truncated":      good[:len(good)-10],
		"bad checksum":   corrupt,
		"count too high": append(append([]byte("PACK\x00\x00\x00\x02\x00\x00\x00\x05"), good[12:len(good)-20]...), good[len(good)-20:]...),
	} {
		if err := Scan(bytes.NewReader(p), Limits{}, func(Object) error { return nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var got []string
	if err := Scan(bytes.NewReader(good), Limits{}, func(o Object) error { got = append(got, string(o.Data)); return nil }); err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "hello,world" {
		t.Fatalf("got %q", got)
	}
}

func FuzzScan(f *testing.F) {
	f.Add(packOf([]byte("hello")))
	f.Add(packOf([]byte("a"), bytes.Repeat([]byte("b"), 300)))
	f.Fuzz(func(t *testing.T, b []byte) {
		Scan(bytes.NewReader(b), Limits{Objects: 64, Total: 1 << 20, Object: 1 << 18}, func(Object) error { return nil })
	})
}

// writeObject writes a non-delta object of type typ.
func writeObject(b *bytes.Buffer, typ int, data []byte) {
	size := len(data)
	c := byte(typ<<4) | byte(size&0x0f)
	size >>= 4
	for size > 0 {
		b.WriteByte(c | 0x80)
		c = byte(size & 0x7f)
		size >>= 7
	}
	b.WriteByte(c)
	zw := zlib.NewWriter(b)
	zw.Write(data)
	zw.Close()
}
