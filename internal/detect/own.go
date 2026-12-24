package detect

import (
	"strings"

	"redactproxy/internal/marker"
)

// OwnNames are the names that a project has for itself, each as its words without
// what stands between them, in lower case: elixirboilerplate.
type OwnNames map[string]bool

// NewOwnNames returns names as a value is compared with them. One that says nothing,
// for it is short or random, is none.
func NewOwnNames(names []string) OwnNames {
	own := OwnNames{}
	for _, n := range names {
		if n = strings.Join(nameWords(n), ""); len(n) >= minTokenLen && textLike(n) && !CommonWord(n) && !saysSecret(n) {
			own[n] = true
		}
	}
	return own
}

// ownFor are the words that a project puts behind its name, for what the value is for:
// a cookie, a database.
var ownFor = words("session key cookie dev development test testing prod production staging local db database")

// Has reports whether v is one of the names, however its words are joined, or one with a
// word behind it that says what it is for: elixir_boilerplate, ElixirBoilerplate,
// _elixir_boilerplate_session.
func (o OwnNames) Has(v string) bool {
	if len(o) == 0 || len(v) > maxTextLike || strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-. ") != "" {
		return false
	}
	ws := nameWords(v)
	n := len(ws)
	return o[strings.Join(ws, "")] || n > 1 && ownFor[ws[n-1]] && o[strings.Join(ws[:n-1], "")]
}

// nameWords returns the words of a name in lower case.
func nameWords(name string) []string {
	return strings.Fields(strings.ToLower(strings.Join(splitIdent(name), " ")))
}

// ownName reports whether v, found as a secret of type t, is what the project calls itself
// and so none: only a password may be that, and it is hidden in its place alone.
func (e *Engine) ownName(t marker.Type, v string) bool {
	return t != marker.Password && t != marker.Hostname && t != marker.Declared && e.own.Has(v)
}
