package detect

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// seedPhrase returns the words of a phrase as a wallet makes one.
func seedPhrase(n int, seed uint64) []string {
	r := rand.New(rand.NewPCG(seed, 77))
	key := make([]byte, n/3*4)
	for i := range key {
		key[i] = byte(r.Uint32())
	}
	sum, bits := sha256.Sum256(key), ""
	for _, b := range append(key, sum[0]) {
		bits += fmt.Sprintf("%08b", b)
	}
	list, ws := strings.Fields(seedList), make([]string, n)
	for i := range ws {
		w, _ := strconv.ParseUint(bits[i*11:i*11+11], 2, 16)
		ws[i] = list[w]
	}
	return ws
}

// mistyped returns the phrase with its last words the other way round and one
// that is in no list: its checksum is wrong.
func mistyped(ws []string) []string {
	ws = slices.Clone(ws)
	ws[1] = "mistyped"
	slices.Reverse(ws[len(ws)-4:])
	return ws
}

// foreign returns as many words of no list that we have: each one backwards.
func foreign(ws []string) (out []string) {
	for _, w := range ws {
		b := []rune(w)
		slices.Reverse(b)
		out = append(out, string(b)+"é")
	}
	return out
}

// shownOf returns the first two words of ws that stand behind each other in text.
func shownOf(text string, ws []string) string {
	for i := range ws[1:] {
		if two := ws[i] + " " + ws[i+1]; strings.Contains(text, two) {
			return two
		}
	}
	return ""
}

// A wallet's seed phrase is hidden under its name in every file of settings, and
// known from there on, whether its checksum is right or not.
func TestSeedPhraseByItsName(t *testing.T) {
	names := strings.Fields("MNEMONIC WALLET_MNEMONIC SEED_PHRASE RECOVERY_PHRASE WALLET_SEED mnemonicPhrase seedWords SECRET_RECOVERY_PHRASE backup-phrase")
	for i, name := range names {
		phrase := seedPhrase(12+i%5*3, uint64(9600+i))
		for _, ws := range [][]string{phrase, mistyped(phrase), foreign(phrase)} {
			for _, f := range settingFiles {
				e, _ := newEngine(t, Config{})
				profile, phrase := ProfileDefault, strings.Join(ws, " ")
				if f.file == ".env" {
					profile = ProfileSecretHeavy
				}
				res, err := e.RedactFile(f.file, fmt.Sprintf(f.format, name, phrase), profile, fromFile)
				if err != nil {
					t.Fatal(err)
				}
				if two := shownOf(res.Text, ws); two != "" {
					t.Errorf("%s: %q shows %q", f.file, res.Text, two)
				} else if len(e.KnownHits("restored "+phrase+" today")) == 0 {
					t.Errorf("%s: %q leaves it unknown elsewhere", f.file, res.Text)
				}
			}
			e, _ := newEngine(t, Config{})
			if res, err := e.RedactField(name, strings.Join(ws, " "), ProfileDefault, fromFile); err != nil || shownOf(res.Text, ws) != "" {
				t.Errorf("%s: %q %v", name, res.Text, err)
			}
		}
	}
}

// Without a name its words and their checksum tell it, whatever stands between
// them.
func TestSeedPhraseByItsChecksum(t *testing.T) {
	numbered := func(format string) func([]string) string {
		return func(ws []string) string {
			out := ""
			for i, w := range ws {
				out += fmt.Sprintf(format, i+1, w)
			}
			return out
		}
	}
	join := func(sep string) func([]string) string {
		return func(ws []string) string { return strings.Join(ws, sep) }
	}
	forms := []struct {
		name, format string
		join         func([]string) string
		gap          testkit.Gap
	}{
		{"argument", `const w = new HDWalletProvider("%s", url)`, join(" "), ""}, {"call", `Wallet.fromMnemonic('%s')`, join(" "), ""},
		{"sentence", "Log in with %s and send the rest.", join(" "), ""}, {"after its name in a sentence", "My seed phrase %s was in the chat.", join(" "), ""},
		{"capitals", "%s", func(ws []string) string { return strings.ToUpper(strings.Join(ws, " ")) }, ""},
		{"list in code", `words = ["%s"]`, join(`", "`), ""}, {"list on lines", "words = [\n  \"%s\"\n]", join("\",\n  \""), ""}, {"commas", "key: %s", join(","), ""},
		{"JSON, which is read string by string", `["%s"]`, join(`", "`), testkit.Leak},
		{"numbers", "%s", numbered("%d. %s\n"), ""}, {"numbers in one line", "Words: %s", numbered("%d) %s "), ""}, {"numbers and stars", "%s", numbered("%d. **%s**\n"), ""}, {"table", "%s", numbered("| %d | %s "), ""},
		{"one to a line", "%s", join("\n"), ""}, {"two spaces", "'%s'", join("  "), ""}, {"line breaks written out", `"%s"`, join(`\n`), ""}, {"comment", "# old wallet:\n# %s", join(" "), ""},
	}
	for _, f := range forms {
		for _, n := range []int{12, 15, 18, 21, 24} {
			ws := seedPhrase(n, uint64(9700+n))
			e, _ := newEngine(t, Config{})
			text := fmt.Sprintf(f.format, f.join(ws)) + "\n"
			res, err := e.Redact(text, ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			shown := slices.IndexFunc(ws, func(w string) bool {
				return strings.Contains(strings.ToLower(res.Text), w) && !strings.Contains(strings.ToLower(f.format), w)
			})
			testkit.Check(t, f.gap, shown < 0, "%s: %q shows a word", f.name, res.Text)
		}
	}
	// Without a name either, a word is wrong, or they are of a list that we don't have.
	for name, ws := range map[string][]string{"mistyped": mistyped(seedPhrase(12, 9750)), "of another language": foreign(seedPhrase(12, 9751))} {
		e, _ := newEngine(t, Config{})
		res, err := e.Redact("My wallet: "+strings.Join(ws, " ")+"\n", ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		testkit.Check(t, testkit.Leak, shownOf(res.Text, ws) == "", "%s: %q shows two words", name, res.Text)
	}
}

// What isn't a phrase, or everybody's: those of the tools for tests, a list of
// words, a sentence about one, the mnemonic of an instruction.
func TestWordsThatAreNoSeedPhrase(t *testing.T) {
	public := []string{
		strings.Repeat("test ", 11) + "junk", strings.Repeat("abandon ", 11) + "about", strings.Repeat("abandon ", 23) + "art",
		"legal winner thank year wave sausage worth useful legal winner thank yellow",
		"myth like bonus scare over problem client lizard pioneer submit female collect",
		"candy maple cake sugar pudding cream honey rich smooth crumble sweet treat",
		"bottom drive obey lake curtain smoke basket hold race lonely fit walk",
	}
	list := strings.Fields(seedList)
	mixed := seedPhrase(24, 9801)
	for i := uint64(9802); len(mixed) < 96; i++ {
		mixed = append(mixed, seedPhrase(24, i)...)
	}
	var cases []inFile
	for _, p := range public {
		for _, f := range settingFiles {
			if !strings.HasPrefix(f.file, ".env") {
				cases = append(cases, inFile{"", f.file, strings.TrimSuffix(fmt.Sprintf(f.format, "MNEMONIC", p), "\n")})
			}
		}
		cases = append(cases, inFile{"", "hardhat.config.js", "accounts: { mnemonic: '" + p + "', count: 20 }"}, inFile{"", "a.sh", `anvil --mnemonic "` + p + `"`})
	}
	wrong := mistyped(seedPhrase(12, 9803))
	wrong[1] = "above"
	cases = append(cases,
		inFile{"", "words.txt", strings.Join(list, " ")}, inFile{"", "words.py", `WORDS = ["` + strings.Join(mixed, `", "`) + `"]`}, inFile{"", "words.md", strings.Join(list[500:512], " ")},
		inFile{"", "a.md", "Our words: " + strings.Join(wrong, " ")}, inFile{"", "package.json", `{"keywords": ["` + strings.Join(wrong, `", "`) + `"]}`},
		inFile{"", "x86.json", `{"mnemonic": "vfmadd", "opcode": "98"}`}, inFile{"", "a.c", `ins.mnemonic = "move";`}, inFile{"", "a.py", "seed = 48174817"}, inFile{"", "a.py", `seed = "a word"`},
		inFile{"", "en.json", `{"mnemonic": "enter the twelve words that your wallet gave you when you made it"}`},
		inFile{"", "a.md", "The recovery phrase consists of twelve words that open the wallet on any other device."},
		inFile{"", "a.md", "Seed phrase: write down all words in this order and keep them in a safe place."},
		inFile{"", "a.sh", `MNEMONIC="word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12"`},
		inFile{"", ".env.example", `MNEMONIC="word word word word word word word word word word word word"`},
	)
	expectReadable(t, cases)
}

// The checksum is what BIP39 says: the examples of the proposal have it.
func TestSeedChecksum(t *testing.T) {
	for n := 12; n <= 24; n += 3 {
		ws := seedPhrase(n, uint64(9900+n))
		if !seedOK(ws) {
			t.Errorf("%d words of a wallet: no phrase", n)
		}
		wrong := 0
		for i := range uint64(256) {
			ws := slices.Clone(ws)
			ws[0] = strings.Fields(seedList)[testkit.Entropy(4, i)[0]]
			if !seedOK(ws) {
				wrong++
			}
		}
		if wrong < 128 {
			t.Errorf("%d words with another one in the first place: %d of 256 have a wrong checksum", n, wrong)
		}
	}
	if len(seedNumbers()) != 2048 {
		t.Errorf("the list has %d words", len(seedNumbers()))
	}
}
