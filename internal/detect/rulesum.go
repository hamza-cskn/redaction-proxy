package detect

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"slices"
	"strings"
	"sync"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// What the rules took for a secret is in the store, and so is which rules they
// were (store.SetRules). A number for them would have to go up by hand with
// every change of a rule, and with every change taken back. The source of this
// package changes by itself, and is the same in the launcher and in the proxy,
// which are built for different machines and share a store. A changed comment
// counts too: then the values are found again once more.
//
// Its tests are not in it: they end in st.go. TestRuleSet tells when another
// file does, and is missing here.
//
//go:embed *[^t].go *[^s]t.go
var ruleText embed.FS

// ruleSet names the rules this program has.
var ruleSet = sync.OnceValue(func() string {
	files, err := ruleText.ReadDir(".")
	if err != nil {
		panic(err) // the program was built without its source
	}
	sum := sha256.New()
	for _, f := range files {
		b, err := ruleText.ReadFile(f.Name())
		if err != nil {
			panic(err)
		}
		sum.Write(b)
	}
	return hex.EncodeToString(sum.Sum(nil))[:16]
})

// takeOver has e's store read by the rules of this program. What others found
// goes stale only if these would not hide it everywhere.
func (e *Engine) takeOver() {
	var ids []string
	set := ruleSet()
	if e.paranoid { // its rules are others, and what they find is known in this mode only
		set += " paranoid"
	}
	for _, en := range e.store.SetRules(set) {
		switch {
		case e.paranoid: // whatever rules found it
			e.store.Keep(en.ID, en.Guess)
		case e.bySelf(en):
			ids = append(ids, en.ID)
		case e.wouldHide(en):
			e.store.Keep(en.ID, en.Guess || en.Again && guessed(en.Rule))
		}
	}
	e.store.Renew(ids...)
}

// bySelf reports whether a rule takes the value of en for a secret with nothing
// around it: a token of a known form, a private key. An address or a host's
// name is found by its form too, but where that stands can say that it is none
// (a version, a drawing), and then these rules are to have their way.
func (e *Engine) bySelf(en store.Entry) bool {
	return !byForm(en.Type) && slices.ContainsFunc(e.formOf(en.Value), func(f Finding) bool { return !f.Guess && !f.weak })
}

// byForm reports whether a value of type t is one by its form: a person's, an
// address, a host's name. A password can have any.
func byForm(t marker.Type) bool {
	return t.Personal() || t == marker.IP || t == marker.Hostname
}

// formOf returns what the rules take all of v for with nothing around it.
func (e *Engine) formOf(v string) []Finding {
	return slices.DeleteFunc(e.scan(v, ProfileDefault, 0, nil), func(f Finding) bool {
		return f.Start != 0 || f.End != len(v) || f.of != nil
	})
}

// wouldHide reports whether the rules hide the value of en in all text once they
// are shown it: one that has a form of its own as it is, any other one as a
// password in a file of settings. There a number of five digits, a plain word
// and what says that something is to be filled in are none (howMatched, plain,
// keyedValueOK), and a name of the code's is one there only (store.Names). In a
// secret file a plain word is a password too.
func (e *Engine) wouldHide(en store.Entry) bool {
	if en.Stale = false; !matched(en) {
		return false // nor did those who found it
	}
	switch lines := armorLines(en.Value); {
	case strings.HasPrefix(en.Rule, "known-value"):
		return false // a piece of another value, or that in another form: found again with it
	case byForm(en.Type):
		return len(e.formOf(en.Value)) > 0
	case len(lines) > 0 && lines[0].rule == en.Rule: // by its armor
		return len(keyBlocks(en.Value)) > 0
	}
	p := ProfileDefault
	if strings.HasPrefix(en.Rule, "secret-heavy") || en.Rule == "discover" {
		p = ProfileSecretHeavy
	}
	return keyedValueOK("password", en.Value, true, marker.Password) &&
		!e.plain("key-context", marker.Password, en.Value, p, store.Origin{InFile: true})
}
