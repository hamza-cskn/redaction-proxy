package detect

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"slices"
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

// takeOver has e's store read by the rules of this program. What says by itself
// what it is stays known: its place may be gone, a file or an answer of an
// earlier run.
func (e *Engine) takeOver() {
	var ids []string
	for _, en := range e.store.SetRules(ruleSet()) {
		if e.bySelf(en) {
			ids = append(ids, en.ID)
		}
	}
	e.store.Renew(ids...)
}

// bySelf reports whether a rule takes the value of en for a secret with nothing
// around it: a token of a known form, a private key. An address or a host's
// name is found by its form too, but where that stands can say that it is none
// (a version, a drawing), and then these rules are to have their way.
func (e *Engine) bySelf(en store.Entry) bool {
	if en.Type.Personal() || en.Type == marker.IP || en.Type == marker.Hostname {
		return false
	}
	return slices.ContainsFunc(e.scan(en.Value, ProfileDefault, 0, nil), func(f Finding) bool {
		return f.Start == 0 && f.End == len(en.Value) && f.Rule != "known-value" && !f.Guess && !f.weak
	})
}
