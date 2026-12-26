package console

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/egress"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/vendor"
)

// A request for approval is put to somebody who may never have heard of a
// proxy. They are told which secret it is, by the name they gave it, where it
// would go and whether it is known to belong there, what each answer does, and
// which one is safe. The sandbox chooses the host, and could choose names: so
// a name is shown only where it can't be the sandbox's (store.Entry.Foreign),
// and none that holds one of the answers.

// Facts is what the store knows of a request.
type Facts interface {
	Facts(id string) (store.Entry, bool)
	Bindings(id string) []store.Binding
	Pending() []store.Approval
	BySandbox(changed store.Changed) bool
	NamedBySandbox(host string) bool
}

// File reads a file of the workspace and says when it last changed.
type File func(name string) (text []byte, changed store.Changed, err error)

// Explain puts a into the user's words. file may be nil.
func Explain(st Facts, file File, a *store.Approval) {
	a.Open = len(st.Pending())
	if e, ok := st.Facts(a.ID); ok {
		var named bool
		a.Secret, named = secret(e)
		if a.Known = belongs(st, file, e, *a); !named {
			a.Known += fmt.Sprintf(" To see it: show approval %d.", a.N)
		}
	}
}

// secret is what a user calls the value of e: "your secret STRIPE_API_KEY (in
// .env)". Of one that has no name, or none that may be shown, it is what it is
// and where it came from.
func secret(e store.Entry) (s string, named bool) {
	what, key, file := kind(e), name(e.Key), name(e.Ref)
	yours := func(where string) (string, bool) {
		if n, ok := strings.CutSuffix(key, " (password)"); ok {
			return "the password in your " + n + where, true
		} else if n, ok := strings.CutSuffix(key, " (key)"); ok {
			return "the key in your " + n + where, true
		} else if key != "" {
			return "your secret " + key + where, true
		}
		return what + where, false
	}
	in := func(place string) string {
		if place == "" {
			return ""
		}
		return " (in " + place + ")"
	}
	switch {
	case e.Rule == "vendor-key":
		return "the key of your model", true
	case e.Source == store.SourceResponse:
		return what + " that " + Place(e.Ref) + " gave to the agent", false
	case e.Source == store.SourceUser:
		return what + " that you typed to the agent", false
	case e.Source == store.SourceSandbox && strings.HasPrefix(e.Ref, "git "):
		return what + " that git showed to the agent", false
	case e.Source != store.SourceFile:
		return what + " that came up in the agent's own work", false
	case e.Rule == store.KeyRule:
		return "the key of redactproxy's own store", true
	case e.Ref == "declared":
		return "a secret of your -declared-file", false
	case e.Ref == "git push":
		return what + " that stands in its commits", false
	case strings.HasPrefix(e.Ref, "env:"):
		key = name(e.Ref[len("env:"):])
		return yours(" (in this terminal's environment)")
	case strings.HasPrefix(e.Ref, "kube:"): // kube:context/namespace/name
		at := strings.Split(e.Ref, "/")
		if file = name(strings.Join(at[max(0, len(at)-2):], "/")); e.Foreign || file == "" {
			return what + " from your Kubernetes cluster", false
		}
		return yours(in("the Kubernetes secret " + file))
	case e.Foreign && file != "" && dotenvRE.MatchString(file):
		return what + " from " + file + ", which changed while the agent could write", false
	case e.Foreign:
		return what + " from a file that changed while the agent could write", false
	}
	return yours(in(file))
}

// dotenvRE is a file's name that says nothing, whoever gave it.
var dotenvRE = regexp.MustCompile(`^\.env(\.[a-z]{1,12})?$`)

// kind is what the value of e is, for one that has no name.
func kind(e store.Entry) string {
	if k, _, _ := egress.Provider(rule(e), ""); k != "" {
		return k
	}
	switch e.Type {
	case marker.Password:
		return "a password"
	case marker.PrivateKey:
		return "a private key"
	case marker.APIKey:
		return "an API key"
	case marker.Token, marker.JWT:
		return "an access token"
	case marker.Certificate:
		return "a certificate"
	}
	return "a secret"
}

// rule is the rule that knows the value of e by its shape: one that was found
// by its name (discover) says nothing of whose it is. "" where others give
// keys of the same shape: many begin with "sk-", and webhooks' with "whsec_".
func rule(e store.Entry) string {
	r := cmp.Or(detect.RuleOf(e.Value), e.Rule)
	if r == "openai-key" && !openaiRE.MatchString(e.Value) || strings.HasPrefix(e.Value, "whsec_") {
		return ""
	}
	return r
}

var openaiRE = regexp.MustCompile(`^sk-(?:proj|svcacct|admin)-|T3BlbkFJ`)

// how is where in a request a value would stand; none where it is the login,
// which is what a secret is for.
var how = map[string]string{
	egress.PosHeader.String():  " in a header of its request",
	egress.PosURL.String():     " in the address it opens",
	egress.PosBody.String():    " in the text of its request",
	egress.PosBodyB64.String(): " in the text of its request, packed as base64",
}

const push = "push" // gitexec's position

// signs reports whether a request is to use a key and not to send it.
func signs(p store.Approval) bool {
	return p.Position == egress.PosSigV4 || p.Position == egress.PosSign.String() || p.Position == egress.PosClientCert
}

const unknown = "It is not known to belong there."

// belongs says whether the secret e is known to belong where a would send it,
// and what a yes gives away.
func belongs(st Facts, file File, e store.Entry, a store.Approval) string {
	const model = "It is for your model alone."
	if e.Rule == "vendor-key" {
		return model
	}
	var homes []string
	login := false // it goes there as a login to a database (store.Login), which this isn't
	for _, b := range st.Bindings(e.ID) {
		if strings.HasPrefix(b.Host, vendor.BindHost("")) {
			return model
		}
		if b.Position == store.Login && b.Host == a.Host {
			login = true
			continue
		}
		if b.Position != egress.PosSign.String() || b.Position == a.Position {
			homes = append(homes, b.Host)
		}
	}
	what, home, theirs := egress.Provider(rule(e), a.Host)
	there := " there."
	if how[a.Position] != "" {
		there = " there as the login, but not" + how[a.Position] + "."
	}
	s := unknown
	switch {
	case (theirs || a.Position == egress.PosSigV4) && strings.Contains("."+a.Host+".", ".amazonaws.com."):
		s = "That is a host at Amazon: one of its own, or one of any customer's."
	case slices.Contains(homes, a.Host), e.Source == store.SourceResponse && e.Ref == a.Host:
		s = "It is known to belong" + there
	case strings.HasPrefix(a.Host, database.Local+":") && slices.Contains(homes, database.Local):
		s = "It is known to belong to a server on your computer, but not to which one: see whether your file means this port."
	case login:
		s = "It is known to belong there, but only for a login to a database, which this isn't."
	case theirs:
		s = "It looks like " + what + ": those belong" + there
	case what != "" && !signs(a):
		s = "It looks like " + what + ": those belong to " + home + "."
	case len(homes) > 0:
		s = "It is known to belong to " + Place(homes[0]) + ", not there."
	case st.NamedBySandbox(a.Host): // so that a file names it proves nothing
		s = "It is not known to belong there: the agent wrote that address into your project."
	case file != nil && e.Source == store.SourceFile && !e.Foreign && names(st, file, e.Ref, a.Host):
		s = "It is not known to belong there, but the same file names that place."
	}
	switch {
	case signs(a):
		s += " The key itself is not sent, but with it the agent can act there in your name."
	case a.Position == push:
		s += " Whoever can read the repository there can read it then."
	case how[a.Position] != "" && gateway.PublicSurface(a.Host):
		s += " What is sent there can become public."
	}
	return s
}

// names reports whether the user's file names host. One that a sandbox may
// have changed proves nothing.
func names(st Facts, file File, name, host string) bool {
	text, changed, err := file(name)
	if err != nil || st.BySandbox(changed) {
		return false
	}
	return regexp.MustCompile(`(?i)(?:^|[^\w.-])` + regexp.QuoteMeta(host) + `(?:$|[^\w.-])`).Match(text)
}

// name is a name in the user's project as a line of the question shows it: the
// end of a long one, and no sign that moves the cursor. "" for one that is
// better left out.
func name(s string) string {
	const most = 48
	if speaks(s) {
		return ""
	}
	r := []rune(s)
	for i, c := range r {
		if !unicode.IsPrint(c) {
			r[i] = '?'
		}
	}
	if len(r) > most {
		return "…" + string(r[len(r)-most+1:])
	}
	return string(r)
}

// Place is a host as the user reads it. Its end says whose it is, and who
// has a.example can put any words before that: so a long name loses its
// beginning, and one that holds an answer all up to there.
func Place(host string) string {
	const most = 60
	host = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_:[]", c) {
			return c
		}
		return '?'
	}, host)
	parts := strings.Split(host, ".")
	for i := len(parts) - 3; i >= 0; i-- {
		if speaks(parts[i]) {
			host = "(misleading name)." + strings.Join(parts[i+1:], ".")
			break
		}
	}
	if len(host) > most {
		host = "…" + host[len(host)-most+1:]
	}
	return host
}

// speaks reports whether a name holds one of the answers. What the sandbox
// chose must not give one to the user.
func speaks(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "approve") || strings.Contains(name, "deny")
}

// Deed is what the agent wants to do, after "may the agent".
func Deed(p store.Approval) string {
	s, to := cmp.Or(p.Secret, "a secret"), Place(p.Host)
	switch {
	case ownOnes(p):
		return "send " + to + " the secrets that came from there" + how[p.Position]
	case p.Position == push:
		return "push " + s + " to " + to
	case p.Position == egress.PosSigV4 || p.Position == egress.PosSign.String():
		return "sign requests to " + to + " with " + s
	case p.Position == egress.PosClientCert:
		return "log in to " + to + " with the certificate of " + s
	}
	return "send " + s + " to " + to + how[p.Position]
}

// ownOnes: the request is for all of a host's own values at once
// (egress.PosBodyB64).
func ownOnes(p store.Approval) bool { return p.ID == "" }

// Question is what the user is asked, with the two answers. back are the keys
// that lead to the console, if it shares a window with OpenCode.
func Question(p store.Approval, back string) string {
	stays, goes := "it stays here", "it belongs there: it may go"
	switch {
	case ownOnes(p):
		stays, goes = "they stay here", "they belong there: they may go"
	case signs(p):
		stays, goes = "it is not used", "it belongs there: it may be used"
	}
	if back != "" {
		back = " From OpenCode you get here with " + back + "; the same keys lead back."
	}
	return fmt.Sprintf("%s\n%s\n"+
		"  deny %d     if you are not sure: %s, and you are not asked again\n"+
		"  approve %d  only if %s now and at later starts\n"+
		"Nothing was sent yet. Type one of the two here and press Enter.%s",
		ask(p), known(p), p.N, stays, p.N, goes, back)
}

func ask(p store.Approval) string {
	return fmt.Sprintf("QUESTION %d: may the agent %s?", p.N, Deed(p))
}

func known(p store.Approval) string {
	if ownOnes(p) {
		return "They are its own, and go to no other place."
	}
	return cmp.Or(p.Known, unknown)
}

// Brief is a question among many, and Notice one that shows elsewhere.
func Brief(p store.Approval) string { return ask(p) + "\n" + known(p) }

func Notice(p store.Approval) string {
	return "May the agent " + Deed(p) + "? Answer in the window where redactproxy runs."
}

const full = "the disk is full"

// Answer is what the user is told of their decision.
func Answer(p store.Approval, approved bool) string {
	saved, until := "", "now and at later starts"
	if p.Unsaved != "" {
		saved, until = "\nThis can't be saved: "+p.Unsaved+". The next start doesn't know it.", "until the sandbox stops"
		if p.Unsaved == full {
			saved = "\nThis can't be saved: the disk is full. Free some space before you stop, or the next start doesn't know it."
		}
	}
	if approved {
		return fmt.Sprintf("Allowed: the agent may %s, %s.%s\nTell the agent to try again. To take it back: deny %d", Deed(p), until, saved, p.N)
	}
	return fmt.Sprintf("Denied: the agent may not %s. If it tries again, it is told no and you are not asked, until the sandbox stops.%s\n"+
		"To take it back: approve %d", Deed(p), saved, p.N)
}
