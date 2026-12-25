package fsproj

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/leaf"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// TestLinear holds the time that a text takes to the size of the text, in all
// that reads one whole. The sandbox writes the files, the requests and the
// answers, and a sync holds the lock of files and git: with the square of the
// size, a file of a megabyte stops the proxy for hours. Each of the texts did
// that somewhere, or is of the kind that would.
func TestLinear(t *testing.T) {
	pw := testkit.Entropy(24, 41)
	r := newRig(t, false, map[string]string{
		".env":       "DB_HOST=10.4.7.8\nDB6=fd12:3456:789a::5\nNET=82.0.0.0/8\nDB_PASSWORD=" + pw + "\n",
		"config.yml": "password: sunshine\nhost: db7.corp-tools.internal\nmail: ada.lovelace@corp-tools.io\n",
	})
	spelled := func(value string) string {
		if s, ok := r.st.Alias(r.entry(value).ID); ok {
			return s
		}
		return r.marker(value)
	}
	ip, ip6, host, email := spelled("10.4.7.8"), spelled("fd12:3456:789a::5"), spelled("db7.corp-tools.internal"), spelled("ada.lovelace@corp-tools.io")

	// In front of the text, and what it repeats.
	const user = "clusters:\n- name: a\n  cluster: {server: https://10.4.7.8}\nusers:\n- name: a\n"
	texts := map[string][2]string{
		"beginnings of a stand-in address": {":", "2001:db8:"},
		"stand-in addresses in a row":      {":", ip6 + ":"},
		"numbers of one":                   {"", "1.198.19."},
		"known networks in a row":          {"", "2.0.0.0/8"},
		"stand-ins":                        {"", ip + " " + ip6 + " " + host + " " + email + " "},
		"markers":                          {"", r.marker(pw) + " " + r.marker("sunshine") + " "},
		"values":                           {"", "10.4.7.8 " + pw + " ada.lovelace@corp-tools.io "},
		"URLs beside stand-ins":            {"", "http://a.b/ " + ip + " "},
		"stand-ins in a URL":               {"http://a.b/", ip + "/"},
		"a host as long as the text":       {"http://", ip + "."},
		"settings without an end":          {"", "pwd="},
		"quotes without an end":            {"", `password="`},
		"passwords of a URL":               {"", "a://b:c@"},
		"databases on this computer":       {"PASSWORD=x\n", "HOST=localhost\nPORT=54321\nredis://:abc@localhost:54321 "},
		"beginnings of a marker":           {"", "__redacted_"},
		"beginnings of a token":            {"", "eyJa.b"},
		"beginnings of a key":              {"", "-----BEGIN "},
		"lines":                            {"", "x\n"},
		"a user of many lines":             {user, "  a\n"},
		"a user of many passwords":         {user, "  password: x\n"},
		"a password without a user":        {strings.Replace(user, "- name: a\nx", "- x", 1), "- password: x\n"},
		"users":                            {user, "- name: a\n  password: x\n"},
		"contexts":                         {user + "  password: x\ncontexts:\n", "- context: {cluster: a, user: a}\n"},
		"contexts of a value over lines":   {user + "  password: |\n" + strings.Repeat("    YWJj\n", 60) + "contexts:\n", "- context: {cluster: a, user: a}\n"},
	}
	text := func(name string, size int) string {
		x := texts[name]
		return x[0] + strings.Repeat(x[1], size/len(x[1]))
	}
	tr := leaf.New(leaf.Config{Face: "ui", Shown: "the TUI", Engine: r.eng, Store: r.st, Alarms: r.bus, Bound: func(string, string) bool { return true }})
	reads := map[string]func(s string){
		"standin.Markers":      func(s string) { standin.Markers(r.st, s) },
		"scrub.StandinMarkers": func(s string) { scrub.StandinMarkers(r.st, s) },
		"scrub.Data":           func(s string) { (&scrub.Standins{Store: r.st}).Data(s) },
		"scrub.Apply":          func(s string) { (&scrub.Standins{Store: r.st}).Apply(s) },
		"leaf.Resolve":         func(s string) { tr.Resolve(s) },
		"leaf.Clear":           func(s string) { tr.Clear(s) },
		"leaf.Chunk": func(s string) {
			var st leaf.Stream
			for c := range slices.Chunk([]byte(s), 4000) {
				tr.Chunk(&st, string(c))
			}
			tr.Rest(&st)
		},
		"kubeconfig": func(s string) { inferBindings("kube.yml", s); KubeServers(s); eksClusters(s) },
		"AWS":        func(s string) { awsKeys(s) },
		"logins":     func(s string) { detect.Logins("a.env", s); detect.Logins("a.yml", s); detect.Logins("a.js", s) },
		"hosts":      func(s string) { detect.LoginHosts(s); stringHosts(s) },
	}
	for read, f := range reads {
		for name := range texts {
			by := testkit.Growth(64<<10, testkit.MostGrowth, func(size int) func() {
				s := text(name, size)
				return func() { f(s) }
			})
			if by >= testkit.MostGrowth {
				t.Errorf("%s, %s: four times the text takes %.0f times as long", read, name, by)
			}
		}
	}

	// These depend on what was read before.
	work := map[string]func(size int) func(){
		"values typed": func(size int) func() {
			s := strings.Repeat("password="+pw+" 10.4.7.8 ", size/45)
			return func() { tr.Redact(s) }
		},
		"a setting typed without an end": func(size int) func() {
			s := strings.Repeat("pwd=", size) // as large as this, nothing of it is kept
			return func() { tr.Redact(s) }
		},
		"cuts": func(size int) func() {
			var s strings.Builder
			for i := range size / 32 {
				fmt.Fprintf(&s, "password: redacted_cut%dx\n", i)
			}
			f := newRig(t, false, map[string]string{"a.yml": s.String()})
			e, i := f.p.byReal["a.yml"], 0
			if len(e.cuts) == 0 {
				t.Fatal("no cut")
			}
			return func() {
				i++
				f.sandboxWrite("a.yml", fmt.Sprintf("n: %d\n", i)+f.readProj("a.yml"))
			}
		},
	}
	// What the rules look into for a name and its value.
	for name, x := range map[string][2]string{
		"backquotes": {"", "`"}, "double quotes": {"", `"`}, "single quotes": {"", "'"}, "quotes in a string without an end": {`"`, `\"`},
		"directives": {"", "requirepass "}, "names in brackets": {"", "{name:"}, "names of a pair": {"{", "name:"}, "settings in one string": {"", `PASSWORD=x\n`},
		"settings that a tag opens": {"", "pwd=<b>"}, "settings that a quote opens": {"", "pwd=«"}, "settings of a string in a string": {"", `pwd=\"x`},
		"names that a text stresses": {"", "**password:**"}, "names over their values": {"", "password:\n x\n"}, "calls in calls": {"", "jwt.sign("}, "words of a wallet": {"", "mnemonic: zebra "},
		"long calls in calls": {"", "jwt.sign({" + strings.Repeat("a ", 200)}, "words of a wallet's list in no order": {"", "zoo able yard acid wolf also vote area unit army type away tree baby toy ball "},
		"options of a pair": {"gh secret set A --body ", "--name a "}, "lines of a command": {"curl ", "-H 'a: b' \\\n"},
		"objects without an end": {"", "{name: password,\n"}, "attributes over lines": {"", "<a name=\"\n"},
		"blocks without an end": {"", "password: |\n"}, "a block of many lines": {"password: |\n", "  a1\n"}, "a block of words": {"password: |\n", "  ab 1\n"}, "blocks in blocks": {"", "password: |\n password: |\n  "},
		"documents without an end": {"", "password=<<EOF\n"}, "strings of three quotes": {"", "password=\"\"\"\na\n"}, "strings over lines": {"", "password=\"a\nb\"\n"}, "strings that end nowhere": {"", "password=\"\n'"},
		"lines that go on": {"password=", "a1\\\n"}, "elements without an end": {"", "<password>\na\n"}, "values below their names": {"", "- name: password\n  value:\n    a1\n    b2\n"},
	} {
		work["scan of "+name] = func(size int) func() {
			s := x[0] + strings.Repeat(x[1], size/len(x[1]))
			return func() { r.eng.Scan(s, detect.ProfileDefault); r.eng.Scan(s, detect.ProfileSecretHeavy) }
		}
	}
	for file, unit := range map[string]string{".netrc": "machine a%d login b password c\n", ".npmrc": "//a%d/:_auth=b\n", "config.json": `"a%d":{"auth":"Yjpj"},`, "app.env": "DB=a://b:c@d%d/e\n"} {
		work[file] = func(size int) func() {
			var s strings.Builder
			for i := 0; s.Len() < size; i++ {
				fmt.Fprintf(&s, unit, i)
			}
			text := s.String()
			if file == "config.json" {
				text = `{"auths":{` + strings.TrimSuffix(text, ",") + "}}"
			}
			if n := len(inferBindings(file, text)); n < size/64 {
				t.Fatalf("%s: %d bindings", file, n)
			}
			return func() { inferBindings(file, text) }
		}
	}
	// References to a password (references.go), each to a setting of its own, or all to one
	// that is set again and again.
	// So little is compared for each that only a larger text shows it.
	for name, x := range map[string]struct {
		unit  string
		times int
	}{
		"references to many settings": {"P%d=x%d\nr://:$P%d@h\n", 8},
		"values of one setting":       {"PW=%d\n", 4},
	} {
		work[name] = func(size int) func() {
			var s strings.Builder
			for i := 0; s.Len() < x.times*size; i++ {
				s.WriteString(strings.ReplaceAll(x.unit, "%d", strconv.Itoa(i)))
			}
			text := s.String() + "U=postgres://u:${PW}@h.example/x\n"
			return func() { referredBindings("a.env", text, "") }
		}
	}
	// Passwords beside the address of their server (detect.Logins), and what could be one.
	for name, x := range map[string][2]string{
		"settings": {"", "A%d_HOST=a\nA%d_PASS=b\n"}, "settings of one name": {"", "HOST=a\nPASS=b%d\n"}, "objects": {"x = {", "a%d: {host: 'a', pass: 'b'},\n"}, "objects in objects": {"x = ", "{host: 'a', pass: 'b', c%d: "},
		"objects of mail's": {"x = ", "{smtp%d: {"}, "sections in sections": {"", "a%d:\n host: a\n pass: b\n"}, "lists in lists": {"", "- - host: a%d\n"}, "a name of names": {"", "host_pass_%d_"}, "values without an end": {"", "pass%d=\"a\nhost='b\n"},
		"hosts with a port in one line": {"", "2001:db8:d1b1:7400 h47.redacted.test "}, "signs": {"", "host=:%d"}, "comments": {"", "/* host: 'a%d', pass: 'b' "}, "strings that go on": {"x = {", "host: 'a%d' +\n// a\n"},
	} {
		for _, file := range []string{"a.yml", "a.js"} {
			work["logins of "+name+" in "+file] = func(size int) func() {
				var s strings.Builder
				s.WriteString(x[0])
				for i := 0; s.Len() < size; i++ {
					s.WriteString(strings.ReplaceAll(x[1], "%d", strconv.Itoa(i)))
				}
				text := s.String()
				return func() { detect.Logins(file, text); detect.LoginHosts(text) }
			}
		}
	}
	// One line of many places, for which its beginning or its end was looked for each time.
	guessing := readers
	guessing.Paranoid = true
	paranoid := detect.New(r.st, guessing)
	const file = "HOST=a.example\nPW=b\n"
	origin := store.Origin{Source: store.SourceSandbox, Ref: "a.txt"}
	if _, err := paranoid.RedactAs("sunflower", marker.Password, "", origin); err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]struct {
		before, unit string
		read         func(s string)
	}{
		"settings in one string, paranoid": {"", `PASSWORD=x\n`, func(s string) { paranoid.Scan(s, detect.ProfileDefault) }},
		"names in YAML, paranoid":          {"", "sunflower, ", func(s string) { paranoid.NamesIn("a.yml", s, map[string]marker.Type{}, map[string]bool{}) }},
		"references":                       {file, "$HOST $PW ", func(s string) { detect.WithReferences("PASSWORD=$PW\n"+s, nil) }},
		"references to a password":         {file, "password=$PW ", func(s string) { detect.WithReferences(s, nil); detect.ReferenceLines(s, nil) }},
		"references of Python":             {"[a]\n" + file, "password=%(PW)s ", func(s string) { detect.WithReferences(s, nil); detect.ReferredNames(s) }},
		"references to a long value": {"", "$HOST ", func(s string) {
			s = "HOST=" + strings.Repeat("a", len(s)) + "\nX=postgres\nPASSWORD=$PW\n" + s
			detect.WithReferences(s, nil)
			detect.Databases(s, nil)
		}},
		"parts that are shown": {"", "x ", func(s string) {
			var shown [][2]int
			for i := 0; i < len(s); i += 16 {
				shown = append(shown, [2]int{i, i + 1})
			}
			if _, err := r.eng.RedactShown("a.txt", s, shown, detect.ProfileDefault, origin); err != nil {
				t.Error(err)
			}
		}},
	} {
		work["one line of "+name] = func(size int) func() {
			s := x.before + strings.Repeat(x.unit, size/len(x.unit))
			return func() { x.read(s) }
		}
	}
	for name, w := range work {
		if by := testkit.Growth(64<<10, testkit.MostGrowth, w); by >= testkit.MostGrowth {
			t.Errorf("%s: four times as many take %.0f times as long", name, by)
		}
	}
}

// One small file of the sandbox's stopped the sync for hours, and with it git
// and what the user changes: a stand-in was looked for from every place in it.
func TestOneFileDoesNotStopTheSync(t *testing.T) {
	r := newRig(t, false, map[string]string{"a.txt": "one\n"})
	by := testkit.Growth(16<<10, testkit.MostGrowth, func(size int) func() {
		s, i := ":"+strings.Repeat("2001:db8:", size/9)+"\n", 0
		return func() {
			i++
			r.sandboxWrite("b.txt", fmt.Sprintf("%d %s", i, s))
		}
	})
	if by >= testkit.MostGrowth {
		t.Errorf("a file of four times the size takes %.0f times as long", by)
	}
	if got := r.readReal("b.txt"); !strings.Contains(got, ":2001:db8:2001:db8:") {
		t.Errorf("the real file is %.40q", got)
	}
}
