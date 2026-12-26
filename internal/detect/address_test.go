package detect

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// knownAddresses are the addresses the tests below look for, each found
// elsewhere before.
var knownAddresses = []string{"23.94.71.18", "10.20.0.0/16", "2a01:4f8:9::5", "fe80::9:1%eth0", "::ffff:10.20.30.4", "2a01:4f8:7::/48", "fd12:9:9::", "115.121.1.15", "5.5.5.5"}

func addressEngine(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	e, st := newEngine(t, Config{})
	for _, v := range knownAddresses {
		if _, err := st.Register(v, marker.IP, store.Origin{Source: store.SourceFile, Ref: "hosts.txt"}); err != nil {
			t.Fatal(err)
		}
	}
	return e, st
}

// putBack puts the values back into redacted text.
func putBack(st *store.Store, s string) string {
	var b strings.Builder
	last := 0
	for _, m := range standin.FindAll(st, s) {
		en, _ := st.Lookup(m.ID)
		b.WriteString(s[last:m.Start] + en.Value)
		last = m.End
	}
	return b.String() + s[last:]
}

// shows redacts text and checks that all of it comes back.
func shows(t *testing.T, e *Engine, st *store.Store, text string) Result {
	t.Helper()
	res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	if got := putBack(st, res.Text); got != text {
		t.Errorf("%q comes back as %q, by way of %q", text, got, res.Text)
	}
	return res
}

// Programs write numbers next to an address with nothing but a dot between
// them. A known address is hidden there too (D-79), and all of the line comes
// back: its stand-in is told by its four groups, and where a digit touches it
// the marker stands.
func TestKnownAddressInALongerNumber(t *testing.T) {
	e, st := addressEngine(t)
	for _, c := range []struct {
		name, text string
		marker     bool // no stand-in
	}{
		{"tcpdump, with its port", "IP 23.94.71.18.443 > 192.0.2.7.51234: Flags [S.]", false},
		{"tcpdump, to it", "IP 192.0.2.7.51234 > 23.94.71.18.443: Flags [S], length 0", false},
		{"netstat of macOS and the BSDs", "tcp4       0      0  23.94.71.18.22         192.0.2.7.51234        ESTABLISHED", false},
		{"the index of a row in an SNMP MIB", "iso.3.6.1.2.1.4.20.1.1.23.94.71.18 = IpAddress: ...", false},
		{"an index of two addresses and their ports", ".1.3.6.1.2.1.6.13.1.1.23.94.71.18.443.23.94.71.18.51234 = INTEGER: established(5)", false},
		// authelia.ldif of authelia/authelia: an OID, which has no address in it.
		{"an OID", "SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )", false},
		{"a name that ends in a digit", "http://web1.23.94.71.18.nip.io/", false},
		{"a version", "v1.23.94.71.18, build 23.94.71.18.7", false},
		{"numbers on both sides", "0.23.94.71.18.0", false},
		{"twice", "23.94.71.18.23.94.71.18", false},
		{"a network", "3.10.20.0.0/16", false},
		{"a digit before it", "923.94.71.18", true},
		{"a digit behind it", "23.94.71.1890", true},
		{"digits on both sides", "923.94.71.1890", true},
		{"digits around a network", "910.20.0.0/161", true},
		{"a digit before an IPv6 address", "12a01:4f8:9::5", true},
		{"digits behind an IPv6 address", "2a01:4f8:9::5123456", true},
		{"IPv6 in tcpdump", "IP6 2a01:4f8:9::5.443 > 2a01:4f8:9::5.51234: Flags [.]", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !everyPath(t, e, c.text) {
				t.Errorf("no address is found in %q", c.text)
			}
			res := shows(t, e, st, c.text)
			for _, v := range []string{"23.94.71.18", "10.20.0.0", "115.121.1.15", "2a01:4f8:9::5"} {
				if strings.Contains(res.Text, v) {
					t.Errorf("%q shows the address: %q", c.text, res.Text)
				}
			}
			if got := strings.Contains(res.Text, "__redacted_"); got != c.marker {
				t.Errorf("%q: %q, want a marker: %v", c.text, res.Text, c.marker)
			}
		})
	}
	// Encoded, the numbers around it are a part of what is hidden.
	for _, form := range encodedForms("3.23.94.71.18.2") {
		if res := shows(t, e, st, "blob "+form); strings.Contains(res.Text, form) {
			t.Errorf("%q is not hidden", form)
		}
	}
}

// Behind the first groups of a stand-in, a stand-in can end another one's. It
// would come back as that one's address, so the marker stands.
func TestStandinReadAsAnother(t *testing.T) {
	e, st := newEngine(t, Config{})
	for v, alias := range map[string]string{"23.94.71.17": "198.19.0.198", "23.94.71.18": "198.19.0.7"} {
		mk, _ := st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
		if _, ok := st.SetAlias(marker.FindAll(mk)[0].ID, alias); !ok {
			t.Fatalf("%s has no stand-in", v)
		}
	}
	for text, want := range map[string]string{
		"3.23.94.71.18":           "3.198.19.0.7",
		"198.19.0.23.94.71.18":    "198.19.0.__redacted_",
		"198.19.1.23.94.71.18":    "198.19.1.198.19.0.7",
		"23.94.71.17.19.0.7":      "198.19.0.198.19.0.7",
		"23.94.71.17.23.94.71.18": "198.19.0.198.198.19.0.7",
	} {
		if res := shows(t, e, st, text); !strings.HasPrefix(res.Text, want) {
			t.Errorf("%q: %q, want %q", text, res.Text, want)
		}
	}
}

// An address that no one has seen is not found in such a number: a port or an
// index makes of it what a version of five parts is (matchIPv4).
func TestUnknownAddressInALongerNumber(t *testing.T) {
	for name, text := range map[string]string{
		"tcpdump, with its port":            "IP 23.94.71.18.443 > 192.0.2.7.51234: Flags [S.]",
		"netstat of macOS and the BSDs":     "tcp4       0      0  23.94.71.18.22         192.0.2.7.51234        ESTABLISHED",
		"the index of a row in an SNMP MIB": "iso.3.6.1.2.1.4.20.1.1.23.94.71.18 = INTEGER: 2",
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := newEngine(t, Config{})
			res, _ := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
			testkit.Check(t, testkit.Leak, !strings.Contains(res.Text, "23.94.71.18"), "%q", res.Text)
		})
	}
}

// Next to anything else a known address is found as well, and comes back.
// What stands for it is an address too, but where it would not be told from
// what is around it.
func TestKnownAddressBesideAnythingElse(t *testing.T) {
	e, st := addressEngine(t)
	markerFor := map[string]string{"5:|": ":", "x|y": "%", "tcp://|:8080": ":", "|:80": ":"}
	for _, v := range knownAddresses {
		bare, _, _ := strings.Cut(v, "/")
		around := []string{
			"", "(|)", "[|]", "<|>", `"|"`, "'|'", "“|”", "`|`", "server=|;", "a,|,b", "5 | 5", "5,|,5", "5-|-5", "to\n|\n5", "5\t|\t5",
			"x|y", "v|", "_|_", "é|é", "host_|_5", // glued
			"it is |.", "it is |. 5 of them", "it is |.\n5", "it is |...", "..|", "/|/", "|\\n5", "5:|", // a sentence, a path, a string
			"http://|/x", "ssh://root@|", "@|", "|=5", "5=|", "|%", "1/|",
			"node.|.nip.io", "web1.|.nip.io", "1.|.nip.io", "a.|.b", // a host's name (nip.io and sslip.io read the address in it)
			"|: 5", "|:\n",
		}
		if bare == v {
			around = append(around, "|/24", "tcp://|:8080", "|:80", "[|]:80", "http://[|]:80/5", "|: unreachable")
		}
		for _, a := range around {
			before, after, _ := strings.Cut(a, "|")
			text := before + v + after
			if !everyPath(t, e, text) {
				t.Errorf("%s is not found in %q", v, text)
			}
			res := shows(t, e, st, text)
			if strings.Contains(res.Text, bare) {
				t.Errorf("%q shows the address: %q", text, res.Text)
			}
			if in, ok := markerFor[a]; strings.Contains(res.Text, "__redacted_") && !(ok && strings.Contains(bare, in)) {
				t.Errorf("%q: %q, want a stand-in", text, res.Text)
			}
		}
	}
	for _, text := range []string{
		"ip6:2a01:4f8:9::5 -all", "addr:2a01:4f8:9::5", "data2a01:4f8:9::5", "2a01:4f8:9::5f00d", // a word before it, or after it
		"2a01:4f8:9::5%eth0", "fe80::9:1%eth0/64", "::ffff:10.20.30.4.5",
		"::ffff:23.94.71.18", "64:ff9b::23.94.71.18", // the end of an IPv6 address
		"6::ffff:10.20.30.4", "1:2:3:4:5:6::ffff:10.20.30.4", "fd12:9:9::5", "fd12:9:9::5:6:7:8:9:10", // or of none, by its groups
		"2a01:4f8:9::5/23.94.71.18", "23.94.71.18/2a01:4f8:9::5",
	} {
		if !everyPath(t, e, text) {
			t.Errorf("no address is found in %q", text)
		}
		shows(t, e, st, text)
	}
}

// A longer number that is an address itself is one of its own, found by its
// rule and hidden whole.
func TestKnownAddressInAnotherAddress(t *testing.T) {
	for _, v := range []string{
		"123.94.71.18", "23.94.71.180", "223.94.71.181", "23.94.71.18/24", "10.20.0.0/16",
		"2a01:4f8:9::51", "2a01:4f8:9::5a", "2a01:4f8:9::5:1", "2a01:4f8:9::5:443", "1:2a01:4f8:9::5", "2a01:4f8:9::5/64", "2a01:4f8:9::5%eth1",
	} {
		e, st := addressEngine(t)
		text := "to " + v + ", 5 times"
		res := shows(t, e, st, text)
		if len(res.Findings) != 1 || res.Findings[0].Value != v || res.Findings[0].Type != marker.IP {
			t.Errorf("%q: %s, want the address %s", text, describe(res.Findings), v)
		}
		mk, _ := st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
		if got, _ := e.MaskKnown(text); got != "to "+mk+", 5 times" {
			t.Errorf("%s, known: %q", v, got)
		}
	}
}

// A known IPv6 address can be the end of a longer one, from the middle of a
// group on. In 2001:db8:1::/64 of netbox-community/netbox it is the 8:1::/64
// that the Japanese translation makes of it. The longer one is documentation's
// and stays as it is in a file (inOpenAddress).
func TestKnownAddressInAGroupOfAnother(t *testing.T) {
	e, st := newEngine(t, Config{})
	if res := shows(t, e, st, "10.1.1.0/24、192.168.10.16/32、2001: DB 8:1::/64"); strings.Contains(res.Text, "8:1::/64") {
		t.Fatalf("not taken for an address any more: %q", res.Text)
	}
	const text = "<code>192.0.2.0/24,2001:db8:1::/64</code>"
	res, err := e.RedactFile("django.po", text, ProfileDefault, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != text {
		t.Errorf("%q", res.Text)
	}
}

// What stands behind an address and a slash is its prefix length, or another
// address: a netmask, as in /etc/exports, or the address of a host without a
// name as Java writes it (InetAddress). The start of that one was taken for a
// prefix length, and the rest of it stayed.
func TestTwoAddressesAndASlash(t *testing.T) {
	for _, c := range []struct {
		text   string
		values []string
	}{
		{"/srv 192.168.1.0/255.255.255.0(rw,sync)", []string{"192.168.1.0", "255.255.255.0"}},
		{"Connection to node -1 (10.4.8.15/10.4.8.15:9092) could not be established.", []string{"10.4.8.15", "10.4.8.15"}},
		{"from 10.4.8.15/24/10.4.8.16", []string{"10.4.8.15/24", "10.4.8.16"}},
		{"10.4.8.15/24, 10.4.8.16/32.", []string{"10.4.8.15/24", "10.4.8.16/32"}},
		{"host 2a01:4f8:9::5/2a01:4f8:9::6 is down", []string{"2a01:4f8:9::5", "2a01:4f8:9::6"}},
		{"host 2a01:4f8:9::5/64/2a01:4f8:9::6/128.", []string{"2a01:4f8:9::5/64", "2a01:4f8:9::6/128"}},
	} {
		e, st := newEngine(t, Config{})
		res := shows(t, e, st, c.text)
		var values []string
		for _, f := range res.Findings {
			values = append(values, f.Value)
		}
		if !slices.Equal(values, c.values) || strings.Contains(res.Text, "__redacted_") {
			t.Errorf("%q: %s in %q, want %q, each with a stand-in", c.text, describe(res.Findings), res.Text, c.values)
		}
	}
}

// Whatever stands around known addresses, what is put in their place is found
// again, and every way of looking for them agrees, a stream cut anywhere too.
// Only for what the sandbox says, and in a file, an address in a drawing is
// none.
func TestKnownAddressPathsAgree(t *testing.T) {
	e, st := addressEngine(t)
	r := rand.New(rand.NewPCG(6, 7))
	pieces := []string{"0", "1", "5", "9", ".", ".", ".", ".", ":", ":", "a", "b", "f", "/", "%", " ", "x", "_", "-", "\n", `"`, `\"`, `\\\"`, "'"}
	starts := []string{` d="M2 `, `"d='m-.1,`, `\nd=\"m`, `<polygon points="`, `<Polyline r="5" points='1 `, ` id="M2 `, `points="3 `}
	numbers := []string{"5.5.5.5", "5.5.5.5", "23.94.71.18", ".275", ".5", "1.2.3", " ", "-", "l", "c4 ", "z", "9"}
	found, drawn := 0, 0
	for range 6000 {
		var b strings.Builder
		add := func(from []string, most int) {
			for range r.IntN(most) {
				b.WriteString(from[r.IntN(len(from))])
			}
		}
		for range 1 + r.IntN(2) {
			add(pieces, 5)
			b.WriteString(knownAddresses[r.IntN(len(knownAddresses))])
			add(pieces, 5)
		}
		if r.IntN(2) == 0 {
			b.Reset()
			add(pieces, 2)
			b.WriteString(starts[r.IntN(len(starts))])
			add(numbers, 6)
			add([]string{`"`, `"`, "'", `\"`, "\n"}, 2)
			add(pieces, 2)
		}
		text := b.String()
		shows(t, e, st, text) // which may learn another address from it
		known, sent := len(e.KnownHits(text)) > 0, len(e.SentHits(text)) > 0
		switch {
		case sent:
			found++
		case known:
			drawn++
		}
		if !known && (sent || slices.ContainsFunc(knownAddresses, func(v string) bool { return strings.Contains(text, v) })) {
			t.Fatalf("no address is found in %q", text)
		}
		res, err := e.RedactFile("a.json", text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		if back := putBack(st, res.Text); back != text {
			t.Fatalf("%q, in a file, comes back as %q", text, back)
		}
		for range 5 {
			cut := r.IntN(len(text) + 1)
			for s, want := range map[*KnownScanner]bool{e.NewKnownScanner(): known, e.NewSentScanner(): sent} {
				hit := s.Write([]byte(text[:cut]))
				if hit == nil {
					hit = s.All([]byte(text[cut:]))
				}
				if (hit != nil) != want {
					t.Fatalf("%q cut at %d: known values: %v, the scanner found one: %v", text, cut, want, hit != nil)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
	if found < 500 || drawn < 50 {
		t.Fatalf("of 6000 texts %d hold an address and %d one in a drawing: the test tests little", found, drawn)
	}
}
