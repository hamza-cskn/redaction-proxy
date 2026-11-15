package detect

import (
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A piece of a known value is matched where the value itself was printed only
// in part (D-79). The match must line up with the right place in the value:
// a PEM footer repeats the words of its header, and a piece found in the
// footer once grew into the text after the block as if it were the header.
func TestPartialMatchesStayAligned(t *testing.T) {
	e := engines(t)()
	body := testkit.Entropy(64, 7)
	v := block(body, "RSA PRIVATE KEY")
	mk, err := e.store.Register(v, marker.PrivateKey, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	o := store.Origin{Source: store.SourceSandbox}

	res, err := e.Redact(v+"\nkeep", ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != mk+"\nkeep" {
		t.Fatalf("got %q, want %q", res.Text, mk+"\nkeep")
	}
	if n := len(e.store.Entries()); n != 1 {
		t.Fatalf("store holds %d values; redacting a known value must not register a longer one", n)
	}

	// A partial print of the body is still caught, without its neighbours.
	res, err = e.Redact("leaked: "+body[10:40]+" end", ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, body[10:26]) || !strings.HasPrefix(res.Text, "leaked: ") || !strings.HasSuffix(res.Text, " end") {
		t.Fatalf("partial print: got %q", res.Text)
	}

	// The armor lines alone are not the secret: another key's header and
	// footer don't match this value.
	other := block(testkit.Entropy(64, 8), "RSA PRIVATE KEY")
	res, err = e.Redact(other, ProfileDefault, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range marker.FindAll(res.Text) {
		if m.ID == marker.FindAll(mk)[0].ID {
			t.Fatalf("another key was matched as part of this one: %q", res.Text)
		}
	}
}

// A value with a repeated part: a piece of the repeat matched in the second
// context must not be extended as if it were the first.
func TestPartialMatchesSkipRepeatedPieces(t *testing.T) {
	e := engines(t)()
	a, r, b := testkit.Entropy(16, 11), testkit.Entropy(24, 12), testkit.Entropy(15, 13)
	// The two copies of r are 40 bytes apart, a multiple of the 8-byte step,
	// so both copies yield the same pieces.
	v := a + r + "\n" + b + r
	if _, err := e.store.Register(v, marker.APIKey, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	res, err := e.Redact("say "+b+r+"\nkeep", ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Text, "say ") || !strings.HasSuffix(res.Text, "__\nkeep") || strings.Contains(res.Text, r[:12]) {
		t.Fatalf("got %q", res.Text)
	}
}

// A key printed with a prefix on every line (grep -n, cat -n) is known with
// those prefixes. A piece that is mostly prefix, with a character of the key
// before it, matched the same prefix after any line ending in that
// character: "the line before" lost its last letter. (This failed one run
// in twenty of TestBehaviorCertBrokenSyntax, whose keys are random.)
func TestPartialMatchesSkipRepeatedRuns(t *testing.T) {
	e := engines(t)()
	const prefix = "deploy/tls/server.pem:"
	// As the public-key rule registers it: from BEGIN, after its line's
	// prefix. Pieces start every 8 bytes after the BEGIN line, and the
	// first body line's last letter is where one starts.
	var lines []string
	for i := range 4 {
		lines = append(lines, testkit.Entropy(63, uint64(20+i))+"A")
	}
	lines[0] = lines[0][:63] + "e"
	var v strings.Builder
	v.WriteString(begin("PUBLIC KEY"))
	for i, l := range append(lines, end("PUBLIC KEY")) {
		v.WriteString("\n" + prefix + strconv.Itoa(i+3) + ":" + l)
	}
	if off := strings.Index(v.String(), "e\n"+prefix); (off-len(begin("PUBLIC KEY")))%8 != 0 {
		t.Fatalf("the piece the case is about doesn't start at %d", off)
	}
	if _, err := e.store.Register(v.String(), marker.PublicKey, store.Origin{Source: store.SourceFile}); err != nil {
		t.Fatal(err)
	}
	text := prefix + "1:the line before\n" + prefix + "2:the line after\n"
	res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != text {
		t.Fatalf("got %q; findings %s", res.Text, describe(res.Findings))
	}
	// The key itself, printed in part, is still caught.
	part := lines[1][5:45]
	if res, _ := e.Redact("leaked: "+part, ProfileDefault, store.Origin{Source: store.SourceSandbox}); strings.Contains(res.Text, part[:16]) {
		t.Fatalf("partial print: got %q", res.Text)
	}
}

func TestUnarmored(t *testing.T) {
	for _, c := range []struct {
		v      string
		lo, hi int
	}{
		{block("BODY", "RSA PRIVATE KEY"), len(testkit.PEM("BEGIN RSA PRIVATE KEY")), len(testkit.PEM("BEGIN RSA PRIVATE KEY")) + len("\nBODY\n")},
		{testkit.PEM("BEGIN PRIVATE KEY") + "-BODY-" + testkit.PEM("END PRIVATE KEY"), len(testkit.PEM("BEGIN PRIVATE KEY")), len(testkit.PEM("BEGIN PRIVATE KEY")) + len("-BODY-")},
		{"no armor at all", 0, len("no armor at all")},
	} {
		if lo, hi := unarmored(c.v); lo != c.lo || hi != c.hi {
			t.Errorf("unarmored(%q) = %d,%d want %d,%d", c.v, lo, hi, c.lo, c.hi)
		}
	}
}

// feed simulates a forwarder: it passes on only what the scanner says is
// safe. It returns how many bytes went out before a known value was found,
// and where in the stream that happened (-1: never).
func feed(s *KnownScanner, data []byte, chunk int) (forwarded int64, hitAt int, hit *KnownHit) {
	for off := 0; off < len(data); off += chunk {
		end := min(off+chunk, len(data))
		h := s.Write(data[off:end])
		if h != nil {
			return forwarded, end, h
		}
		forwarded = s.Safe()
	}
	return int64(len(data)), -1, nil
}

func TestKnownScannerStreams(t *testing.T) {
	e := engines(t)()
	v := testkit.GitHub(31)
	mk, _ := e.store.Register(v, marker.Token, store.Origin{Source: store.SourceResponse, Ref: "api.example.com"})
	prefix := []byte(testkit.Entropy(100, 32) + "\x00\x01\xff")
	// Each form, and the part of it that encodes the value: bytes before
	// that part may pass on, bytes of it may not.
	for _, f := range [][2]string{{v, v}, {b64(v), b64(v)}, {"xx" + b64("ab" + v)[2:], b64Embedded(v, 2)}} {
		form, core := f[0], f[1]
		data := append(append(append([]byte{}, prefix...), form...), []byte("\x00tail")...)
		coreAt := int64(strings.Index(string(data), core))
		for chunk := 1; chunk <= len(data); chunk++ {
			s := e.NewKnownScanner()
			forwarded, hitAt, hit := feed(s, data, chunk)
			if hit == nil {
				t.Fatalf("form %.10q…, chunk %d: not found", form, chunk)
			}
			if hit.ID != marker.FindAll(mk)[0].ID || hit.Type != marker.Token {
				t.Fatalf("hit %+v", hit)
			}
			if forwarded > coreAt {
				t.Fatalf("form %.10q…, chunk %d: %d bytes passed on before the hit at %d; the value starts at %d",
					form, chunk, forwarded, hitAt, coreAt)
			}
		}
	}
	clean := []byte(testkit.Entropy(500, 33))
	for chunk := 1; chunk <= 64; chunk++ {
		if forwarded, _, hit := feed(e.NewKnownScanner(), clean, chunk); hit != nil || forwarded != int64(len(clean)) {
			t.Fatalf("clean data, chunk %d: hit %v, forwarded %d", chunk, hit, forwarded)
		}
	}
}

func TestKnownHits(t *testing.T) {
	e := engines(t)()
	v := testkit.GitHub(34)
	mk, _ := e.store.Register(v, marker.Token, store.Origin{Source: store.SourceFile})
	hits := e.KnownHits("Authorization: token " + v)
	// One hit per occurrence, spanning the value, though its pieces match too.
	if len(hits) != 1 || hits[0].ID != marker.FindAll(mk)[0].ID || hits[0].Start != len("Authorization: token ") || hits[0].End != len("Authorization: token ")+len(v) {
		t.Fatalf("got %+v", hits)
	}
	if hits := e.KnownHits("nothing here"); len(hits) != 0 {
		t.Fatalf("got %+v", hits)
	}
}
