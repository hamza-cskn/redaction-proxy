// Package store is the persistent marker store: the marker↔value mapping,
// encrypted on disk with AES-256-GCM.
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"redactproxy/internal/marker"
	"redactproxy/internal/statedir"
)

// Source says where a value was first seen.
type Source string

const (
	SourceFile     Source = "file"     // pre-session scrub of files and env vars
	SourceSandbox  Source = "sandbox"  // sandbox output seen on the LLM path
	SourceResponse Source = "response" // a response from a host (Anthropic or a third party)
	SourceUser     Source = "user"     // typed or pasted by the user in the TUI
	SourceAgent    Source = "agent"    // what an agent without a sandbox sends to its model (proxied mode)
)

// Origin describes one observation of a value. It never holds the value.
type Origin struct {
	Source    Source
	Ref       string // file path or host
	InSandbox bool   // the sandbox holds the real value
	Rule      string // the detection rule that found it
	// Unmatched registers a plain word that is hidden where it was found
	// but is no known value: detection doesn't match it elsewhere, and
	// egress doesn't refuse it (the value of a Kubernetes Secret's key
	// that names no secret, such as namespace; a word found as a password
	// by its key's name alone, outside a secret file). A registration
	// without it makes the value matched for good.
	Unmatched bool
	// InSettings says that the text is a file of settings: what stands there
	// without quotes is a value and no code.
	InSettings bool
	// InJSON says that it is a JSON file, InCode one in a programming language.
	InJSON, InCode bool
	// Guess says that only the value's surroundings or its shape make it a
	// secret: a key's name before it, a name that ends in .local. Code has
	// such values too (Names).
	Guess bool
	// InFile says that the text is what a file holds, not its name or a
	// program's output. Chosen says that it is what a command prints that the
	// sandbox gave: whatever stands around a value says nothing about it.
	InFile, Chosen bool
	// AsIs says what the file shows as it stands (left.go). Ignored says that git
	// ignores the file: it is somebody's own, and no name of a folder opens it.
	AsIs    AsIs
	Ignored bool
	// InTexts says that the file holds what a program says in some language.
	InTexts bool
	// InLogins says that the file is a list of logins, a name and a password on
	// each line.
	InLogins bool
	// Kept says that it was found through a value that is Kept: a piece of it,
	// or the value in another form.
	Kept bool
	// Key is what the value is called there: a variable, a setting. Changed is
	// when the file last did, zero for one that the sandbox can't write
	// (Entry.Foreign).
	Key     string
	Changed Changed
}

// Matching says how a value that MatchEverywhere was called for is matched.
type Matching uint8

const (
	AsWord  Matching = 1 + iota // where it stands as a whole word
	AsBytes                     // wherever its bytes occur
)

// Entry is one marker↔value mapping.
type Entry struct {
	ID         string      `json:"id"`
	Type       marker.Type `json:"type"`
	Value      string      `json:"value"`
	Source     Source      `json:"source"`
	Ref        string      `json:"ref,omitempty"`
	Rule       string      `json:"rule,omitempty"`
	InSandbox  bool        `json:"in_sandbox"`
	Containers []string    `json:"containers"`
	Created    time.Time   `json:"created"`
	Unmatched  bool        `json:"unmatched,omitempty"` // see Origin.Unmatched
	// Declared: the user declared the value after it was registered with
	// another type. It is matched as a declared value (however short) and
	// its origin is the declaration's, but its type, and so its marker,
	// stay as they were, so markers already issued stay valid.
	Declared bool `json:"declared,omitempty"`
	// Settled: the sandbox may have been given the marker, so a file that
	// puts the value next to a host may be the sandbox's work (see Settle).
	Settled bool `json:"settled,omitempty"`
	// Learned is the store's version that brought the value, or the one
	// since which it is matched more widely (learn). It is 0 for a value
	// of an earlier run.
	Learned uint64 `json:"-"`
	// Guess: nothing but guesses speak for the value (Origin.Guess). Name:
	// it is a name in the code (Names, Words).
	Guess bool `json:"guess,omitempty"`
	Name  bool `json:"name,omitempty"`
	// Everywhere: matched in all text, whatever word it is, in the way
	// given (MatchEverywhere).
	Everywhere Matching `json:"everywhere,omitempty"`
	// Moved: the sandbox put the value, by its marker, where no rule finds it
	// (SetMoved). What is hidden in its place only has its places instead (Move).
	Moved bool `json:"moved,omitempty"`
	// Stale: other rules took the value for a secret, and the rules of today
	// have not yet (SetRules). Its marker stands for it, and it is matched
	// nowhere.
	Stale bool `json:"stale,omitempty"`
	// Kept: they have not either, but would hide it in all text if they were
	// shown it, so it is known all the same (Keep). So is what was found
	// through it.
	Kept bool `json:"kept,omitempty"`
	// Again: the code may still have it as a name (Names), though it is settled:
	// these rules found it as if it were new, or those before never asked.
	Again bool `json:"again,omitempty"`
	// Key is what the value is called where it was found (Origin.Key). Foreign:
	// a sandbox may have written that, and the file's name (see era.go).
	Key     string `json:"key,omitempty"`
	Foreign bool   `json:"foreign,omitempty"`
	// Reads is the marker ID of what a program reads where a URL has this value as
	// its password (ReadAs), read its value.
	Reads string `json:"reads,omitempty"`
	read  string
	// earlier: of an earlier run, and not registered in this one yet.
	earlier bool
}

// ByUser reports whether the user declared the value, by hand. What discover finds is
// declared too, by its rule.
func (e *Entry) ByUser() bool {
	return (e.Declared || e.Type == marker.Declared) && e.Rule != "discover"
}

// Marker returns the entry's marker.
func (e Entry) Marker() string { return marker.Format(e.Type, e.ID) }

// AsRead returns the entry's value as a program reads it, and sends it on. If the store
// wasn't told (ReadAs), as with one of an earlier version, the rule says it.
func (e Entry) AsRead() string {
	if e.read != "" {
		return e.read
	}
	return AsRead(e.Rule, e.Value)
}

// Escaped stands before the rule of a value that was found in a URL which is escaped as
// a whole, ?next=https%3A%2F%2Fapp%3AZq7%252FkP2m%40host, and is escaped once more there.
const Escaped = "decoded/escaped/"

// AsRead returns value, which rule found, as a program reads it. A URL has its password
// in escapes, postgres://app:Zq7%2FkP2m@db, and the program logs in without them. One
// that is hidden with its URL stays as it is.
func AsRead(rule, value string) string {
	times := 1 + strings.Count(rule, Escaped)
	if strings.ReplaceAll(rule, Escaped, "") != "url-password" || strings.Contains(value, "://") {
		return value
	}
	for range times {
		v, err := url.PathUnescape(value)
		if err != nil {
			break
		}
		value = v
	}
	return value
}

// Store holds every registered value. It is safe for concurrent use.
type Store struct {
	// OnQueue, if set before the store is used, is called with each new
	// request for approval: the one place that tells the user of all of
	// them.
	OnQueue func(Approval)

	mu        sync.RWMutex
	path      string
	aead      cipher.AEAD
	minter    *marker.Minter
	container string
	byID      map[string]*Entry
	texts     map[string][]string   // marker ID → those of the texts by which URLs have the value (reads.go)
	relayed   map[[32]byte]struct{} // hashes of signed or opaque content relayed from Anthropic
	pending   []Approval            // blocked de-redactions waiting for a decision
	queued    int                   // the next request's number (Approval.N)
	bindings  map[string][]Binding  // marker ID → where the value may go
	sent      map[string][]Sent     // host → the values it got that nothing else would match in its answers (sent.go)
	moved     map[string]*moved     // marker ID → where it was put and no rule finds it (moved.go)
	matchers  uint64                // changes with those (MovedVersion)
	moves     uint64                // and with every new place (Moves)
	exempt    map[[32]byte]bool     // hashes of values the user said are no secrets
	returned  []Returned            // and what stood for them (returned.go)
	left      map[[32]byte]struct{} // of values that a file shows as they are (Leave); not written
	approved  []Approval
	denied    []Approval // what the user said no to, for as long as the store is open
	// When a sandbox could write into the workspace (see era.go).
	ran, gone, began time.Time
	watched          bool                // since the first sandbox: the hosts that one names are kept (hosts.go)
	named            map[string]bool     // those
	standins         []Standin           // stand-ins for client certificates in mounted files
	aliases          map[string]string   // marker ID → alias (standin.go)
	byAlias          map[string]string   // alias → marker ID
	keyAliases       map[string][]string // how the alias of a key begins → those (standin.go)
	keyPairs         []KeyPair           // signing keys (keypair.go)
	signed           map[string]string   // host → the name a signature for it covers
	settled          bool                // Settle was called: values are registered settled
	large            []Large             // values too large to be entries (large.go)
	largeAt          map[largeKey]int    // where each stands in large
	sumKey           uint64
	rules            string // the rules it is read by (SetRules)
	version          uint64
	// learned lists the values registered or matched more widely since
	// version base, one for each version after it: see Since. "" is a large
	// value, which is no entry.
	learned []string
	base    uint64
	dirty   bool
}

// fileMagic begins a store file, and ends in the number of its format. A
// program refuses a number it doesn't know. One from before 2 knows no
// stand-in for an address of mail or for a whole network, one from before 3
// none for a public key: it would take one for text of the sandbox's, and
// write it over the user's value. What such a program wrote is read
// (earlierMagics).
const fileMagic = "RPSTORE3"

var earlierMagics = []string{"RPSTORE1", "RPSTORE2"}

// Open loads or creates the store at path. masterKey (32 bytes, from the host
// keychain via the launcher) derives the file encryption key and the marker
// HMAC key. containerID is the launcher-assigned ID of the container this
// proxy serves.
func Open(path string, masterKey []byte, containerID string) (*Store, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("store: master key must be 32 bytes")
	}
	if containerID == "" {
		return nil, errors.New("store: container ID required")
	}
	encKey, err := hkdf.Key(sha256.New, masterKey, nil, "redactproxy store encryption v1", 32)
	if err != nil {
		return nil, err
	}
	idKey, err := hkdf.Key(sha256.New, masterKey, nil, "redactproxy marker id v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	minter, err := marker.NewMinter(idKey)
	if err != nil {
		return nil, err
	}
	sumKey, err := hkdf.Key(sha256.New, masterKey, nil, "redactproxy large value sums v1", 8)
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, aead: aead, minter: minter, container: containerID, version: 1, base: 1,
		sumKey: binary.LittleEndian.Uint64(sumKey),
		byID:   map[string]*Entry{}, texts: map[string][]string{}, relayed: map[[32]byte]struct{}{}, exempt: map[[32]byte]bool{},
		bindings: map[string][]Binding{}, sent: map[string][]Sent{}, moved: map[string]*moved{}, named: map[string]bool{},
		aliases: map[string]string{}, byAlias: map[string]string{}, keyAliases: map[string][]string{},
		signed: map[string]string{}, largeAt: map[largeKey]int{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: read: %w", err)
	}
	ns := s.aead.NonceSize()
	if len(data) < len(fileMagic)+ns {
		return errors.New("store: not a store file")
	}
	switch magic := string(data[:len(fileMagic)]); {
	case magic == fileMagic || slices.Contains(earlierMagics, magic):
	case strings.HasPrefix(magic, strings.TrimRight(fileMagic, "0123456789")):
		return errors.New("store: another version of redactproxy wrote it: go on with that one, or run redactproxy reset first")
	default:
		return errors.New("store: not a store file")
	}
	nonce := data[len(fileMagic) : len(fileMagic)+ns]
	plain, err := s.aead.Open(nil, nonce, data[len(fileMagic)+ns:], data[:len(fileMagic)])
	if err != nil {
		return errors.New("store: decryption failed (wrong key or corrupted file)")
	}
	c := contents{Bindings: s.bindings, Signed: s.signed, Sent: s.sent}
	if err := json.Unmarshal(plain, &c); err != nil {
		return errors.New("store: corrupted contents")
	}
	for _, e := range c.Entries {
		s.byID[e.ID], e.earlier = e, true
		e.Stale = e.Stale && !e.Kept // it ended before its projection was done (Recall)
		s.noteText(e)
	}
	s.rules, s.ran, s.gone, s.watched = c.Rules, c.Ran, c.Gone, c.Watched
	for _, h := range c.Named {
		s.named[h] = true
	}
	for _, e := range c.Entries {
		if c.Ran.IsZero() && e.Settled { // an earlier version's: when, it doesn't say
			e.Foreign = e.Source == SourceFile
			if s.ran.IsZero() || e.Created.Before(s.ran) {
				s.ran = e.Created
			}
		}
	}
	s.pending, s.approved, s.bindings, s.standins = c.Pending, c.Approved, c.Bindings, c.Standins
	s.queued = c.Queued
	if c.Queued == 0 { // an earlier version's: it gave the same numbers anew
		for _, of := range [][]Approval{s.pending, s.approved} {
			for i := range of {
				of[i].N = s.queued
				s.queued++
			}
		}
	}
	s.keyPairs, s.signed, s.sent = c.KeyPairs, c.Signed, c.Sent
	if err := s.loadMoved(c.Moved); err != nil {
		return err
	}
	for _, l := range c.Large {
		s.addLarge(l)
	}
	for id, a := range c.Aliases {
		s.aliases[id], s.byAlias[a] = a, id
		s.noteKeyAlias(a)
	}
	for a, id := range c.Replaced {
		if _, ok := s.aliases[id]; ok {
			s.byAlias[a] = id
		}
	}
	for _, h := range c.Exempt {
		sum, ok := parseSum(h)
		if !ok {
			return errors.New("store: corrupted contents")
		}
		s.exempt[sum] = true
	}
	s.returned = c.Returned
	for _, h := range c.Relayed {
		sum, ok := parseSum(h)
		if !ok {
			return errors.New("store: corrupted contents")
		}
		s.relayed[sum] = struct{}{}
	}
	return nil
}

// parseSum reads a SHA-256 sum in hex.
func parseSum(s string) (sum [32]byte, ok bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(sum) {
		return sum, false
	}
	return [32]byte(b), true
}

// sumsOf returns the sums that m has, in hex and in order.
func sumsOf[V any](m map[[32]byte]V) []string {
	out := make([]string, 0, len(m))
	for sum := range m {
		out = append(out, hex.EncodeToString(sum[:]))
	}
	slices.Sort(out)
	return out
}

// contents is the store file's plaintext.
type contents struct {
	Rules    string               `json:"rules,omitempty"` // which wrote it (SetRules)
	Entries  []*Entry             `json:"entries"`
	Relayed  []string             `json:"relayed,omitempty"` // hex SHA-256 hashes
	Pending  []Approval           `json:"pending,omitempty"`
	Approved []Approval           `json:"approved,omitempty"`
	Bindings map[string][]Binding `json:"bindings,omitempty"`
	Exempt   []string             `json:"exempt,omitempty"` // hex SHA-256 of values
	Standins []Standin            `json:"standins,omitempty"`
	Aliases  map[string]string    `json:"aliases,omitempty"`          // marker ID → alias
	Replaced map[string]string    `json:"replaced_aliases,omitempty"` // alias → marker ID (Realias)
	KeyPairs []KeyPair            `json:"key_pairs,omitempty"`
	Signed   map[string]string    `json:"signed_names,omitempty"` // host → name
	Large    []Large              `json:"large,omitempty"`
	Sent     map[string][]Sent    `json:"sent,omitempty"` // host → values
	Queued   int                  `json:"queued,omitempty"`
	Ran      time.Time            `json:"ran,omitzero"` // see era.go
	Gone     time.Time            `json:"gone,omitzero"`
	Watched  bool                 `json:"watched,omitempty"` // see hosts.go
	Named    []string             `json:"named_hosts,omitempty"`
	// Moved are the values that were put where no rule finds them, by marker ID.
	Moved map[string]movedValue `json:"moved,omitempty"`
	// Returned are the values that are no secrets any more, by their markers.
	Returned []Returned `json:"returned,omitempty"`
}

// KeyRule is the rule of the entry that is the store's own key.
const KeyRule = "store-key"

// Exempt removes a value the user said is no secret (a detector's false
// positive) and keeps it from being registered again. Its markers no longer
// resolve: what holds them shows them as they are. So do the pieces of it that
// were found in other text: another value that has one too finds it again. The same
// password as a URL has it is none either (ReadAs). A vendor's key is not
// exempted, nor the store's own; what the user declared isn't either, which the
// console sees to (it knows the declared file).
func (s *Store) Exempt(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.byID[id]; !ok {
		hash, ok := s.dropLarge(id)
		if !ok {
			return fmt.Errorf("store: no value with marker ID %s", id)
		}
		s.exempt[hash] = true
	} else if e.Rule == "vendor-key" {
		return errors.New("store: an LLM vendor's key stays a secret: the proxy holds it for the sandbox " +
			"(to stop using it, start without it in the environment)")
	} else if e.Rule == KeyRule {
		return errors.New("store: that is the key of the store itself: it stays a secret")
	} else {
		for _, x := range s.alike(id) {
			if e := s.byID[x]; e != nil { // else a piece of one before it
				s.exemptEntry(e)
			}
		}
	}
	s.anew()
	return nil
}

// anew notes a change of which Since can't tell: a value left. s.mu is held.
func (s *Store) anew() {
	s.version++
	s.base, s.learned, s.dirty = s.version, nil, true
}

// drop takes the value with this ID out. s.mu is held.
func (s *Store) drop(id string) {
	if e := s.byID[id]; e != nil && len(s.texts[e.Reads]) > 0 {
		s.texts[e.Reads] = slices.DeleteFunc(s.texts[e.Reads], func(t string) bool { return t == id })
	}
	for _, t := range s.texts[id] {
		s.byID[t].Reads = ""
	}
	delete(s.texts, id)
	delete(s.byID, id)
	s.unmove(id)
	delete(s.bindings, id)
	maps.DeleteFunc(s.byAlias, func(_, of string) bool { return of == id })
	delete(s.aliases, id)
}

// Exempted reports whether value is no secret: by its nature (NonSecret),
// or because the user said so.
func (s *Store) Exempted(value string) bool {
	if NonSecret(value) {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.exempt[sha256.Sum256([]byte(value))]
}

// wellKnown are the addresses everyone knows: they say nothing about the
// network they were found in, and a stand-in for one only hides what a
// reader needs (which resolver, that the address is an example). Private
// ranges are not here: 10.0.0.1 is somebody's network. Nor is fe80::/10,
// whose addresses carry a machine's MAC. What the gateway may connect to
// is another matter and not decided here: it never dials the metadata
// address, whatever stands in the text.
var wellKnown = func() (ps []netip.Prefix) {
	for _, s := range []string{
		"172.17.0.1/32",      // the gateway of Docker's default bridge: every Docker host's
		"255.255.255.255/32", // broadcast
		"224.0.0.0/4",        // multicast: groups, not machines
		"ff00::/8",
		"169.254.169.254/32", // the clouds' metadata service: the same in every cloud
		"192.0.2.0/24",       // documentation (RFC 5737, RFC 3849): nobody's
		"198.51.100.0/24",
		"203.0.113.0/24",
		"2001:db8::/32",
		"8.8.8.8/32", "8.8.4.4/32", "2001:4860:4860::8888/128", "2001:4860:4860::8844/128", // Google's resolvers
		"1.1.1.1/32", "1.0.0.1/32", "2606:4700:4700::1111/128", "2606:4700:4700::1001/128", // Cloudflare's
		"9.9.9.9/32", "149.112.112.112/32", "2620:fe::fe/128", "2620:fe::9/128", // Quad9's
		"208.67.222.222/32", "208.67.220.220/32", "2620:119:35::35/128", "2620:119:53::53/128", // OpenDNS's
		// GitHub's own networks, which https://api.github.com/meta lists for everybody.
		"140.82.112.0/20", "143.55.64.0/20", "185.199.108.0/22", "192.30.252.0/22", "2606:50c0::/32", "2a0a:a440::/29",
		"93.184.216.34/32", "93.184.215.14/32", "2606:2800:220:1:248:1893:25c8:1946/128", // what example.com had
	} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// widest is the prefix length of the largest network anyone calls their
// own: fc00::/7, IPv6's private space. Public addresses are given out in
// smaller parts, /8 in IPv4 and /12 in IPv6. A larger network (128.0.0.0/1,
// half of a VPN's default route) is a part of the Internet, not of someone's
// network. There are too few of its size for each to have a stand-in.
const widest = 7

// NonSecret reports whether value is no secret by its nature: a loopback
// or unspecified address, the name localhost, an address everyone knows
// (wellKnown), or a network too large to be anybody's (widest). Every
// machine has the first, the sandbox too, so one found there says nothing
// about the one that was registered. Such a value is not detected, not
// registered and not matched.
func NonSecret(value string) bool {
	if strings.EqualFold(value, "localhost") {
		return true
	}
	// An address with its zone and its length is never this long. A finding
	// can be the whole rest of a line, and be asked about at every place in it.
	if len(value) > 128 {
		return false
	}
	a, err := netip.ParseAddr(value)
	if err != nil {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return false
		}
		if p.Bits() < widest && p == p.Masked() {
			return true
		}
		a = p.Addr()
	}
	a = a.WithZone("").Unmap()
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	return slices.ContainsFunc(wellKnown, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Binding says a value may go to Host in Position: it came with its
// destination attached (a URL's credentials, a kubeconfig's token, a .netrc
// entry), or beside it (Login).
type Binding struct {
	Host     string `json:"host"`
	Position string `json:"position"`
	Ref      string `json:"ref"` // where the binding was found
}

// Bind records that the value with marker ID id may go to host at position.
func (s *Store) Bind(id string, b Binding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.bindings[id], func(x Binding) bool { return x.Host == b.Host && x.Position == b.Position }) {
		return
	}
	s.bindings[id] = append(s.bindings[id], b)
	s.dirty = true
}

// Bound reports whether the value with marker ID id is bound to host at
// position.
func (s *Store) Bound(id, host, position string) bool {
	return slices.ContainsFunc(s.Bindings(id), func(x Binding) bool { return x.Host == host && x.Position == position })
}

// BoundHost reports whether the value with marker ID id is bound to host
// at any position of a request: for a login to a database alone (Login) it isn't.
func (s *Store) BoundHost(id, host string) bool {
	return slices.ContainsFunc(s.Bindings(id), func(x Binding) bool { return x.Host == host && x.Position != Login })
}

// Approval is a blocked de-redaction waiting for, or given, the user's
// approval. It holds only facts — the value's type, source and rule,
// the destination and the field — never text the agent wrote.
type Approval struct {
	ID       string      `json:"id"` // marker ID
	Type     marker.Type `json:"type"`
	Source   Source      `json:"source"`
	Rule     string      `json:"rule,omitempty"`
	Host     string      `json:"host"`
	Position string      `json:"position"`
	Reason   string      `json:"reason,omitempty"`
	Count    int         `json:"count"`
	// N is the number the console names the request by. It stays while
	// the request waits, whatever is decided before it; a restart numbers
	// the waiting ones anew.
	N     int       `json:"n"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// asked: the user was told of it since the store was opened.
	asked bool
	// Secret and Known are the request in the user's words: which secret, and
	// whether it is known to belong to the host. Open is how many wait, and
	// Unsaved why a decision is not on the disk. The console fills them in when
	// it tells of the request (console.Explain); no store has them.
	Secret  string `json:"secret,omitempty"`
	Known   string `json:"known,omitempty"`
	Open    int    `json:"open,omitempty"`
	Unsaved string `json:"unsaved,omitempty"`
}

// asks reports whether a is a request for one of the values ids to go to host at position.
func (a Approval) asks(ids []string, host, position string) bool {
	return a.Host == host && a.Position == position && slices.Contains(ids, a.ID)
}

// Queue records a blocked de-redaction for approval. The value's facts come
// from its entry; a request already pending is counted, not repeated. It
// returns true for one that the user said no to: they aren't asked again, and
// it is counted there.
func (s *Store) Queue(a Approval) (denied bool) {
	a, isNew, denied := s.queue(a)
	if isNew && s.OnQueue != nil {
		s.OnQueue(a)
	}
	return denied
}

func (s *Store) queue(a Approval) (_ Approval, isNew, denied bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, ids := time.Now().UTC(), s.alike(a.ID)
	again := func(of []Approval) *Approval {
		i := slices.IndexFunc(of, func(b Approval) bool { return b.asks(ids, a.Host, a.Position) })
		if i < 0 {
			return nil
		}
		of[i].Count++
		of[i].Last = now
		s.dirty = true
		return &of[i]
	}
	if d := again(s.denied); d != nil {
		return *d, false, true
	}
	if p := again(s.pending); p != nil {
		isNew = !p.asked // one that waits since an earlier session
		p.asked = true
		return *p, isNew, false
	}
	if e, ok := s.byID[a.ID]; ok {
		a.Type, a.Source, a.Rule = e.Type, e.Source, e.Rule
	} else if i, ok := s.largeAt[largeKey{id: a.ID}]; ok {
		a.Type, a.Source, a.Rule = s.large[i].Type, s.large[i].Source, s.large[i].Rule
	}
	a.Count, a.First, a.Last, a.asked = 1, now, now, true
	a.N = s.queued
	s.queued++
	s.pending = append(s.pending, a)
	s.dirty = true
	return a, true, false
}

// Pending returns the requests waiting for a decision.
func (s *Store) Pending() []Approval {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.pending)
}

// Denied returns what the user said no to since the store was opened, and
// Allowed what they said yes to since it was made.
func (s *Store) Denied() []Approval {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.denied)
}

func (s *Store) Allowed() []Approval {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.approved)
}

// DecideNumber approves or denies the request with number n (Approval.N), and
// returns it. The last word counts: what was decided before can be decided
// anew. An approval persists; a denial holds as long as the store is open.
func (s *Store) DecideNumber(n int, approve bool) (Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, of := range []*[]Approval{&s.pending, &s.denied, &s.approved} {
		i := slices.IndexFunc(*of, func(a Approval) bool { return a.N == n })
		if i < 0 {
			continue
		}
		a, to := (*of)[i], &s.denied
		if approve {
			to = &s.approved
		}
		*of = slices.Delete(*of, i, i+1)
		*to = append(*to, a)
		s.dirty = true
		return a, nil
	}
	return Approval{}, fmt.Errorf("store: no request %d", n)
}

// Decide is DecideNumber for pending request i.
func (s *Store) Decide(i int, approve bool) error {
	ps := s.Pending()
	if i < 0 || i >= len(ps) {
		return fmt.Errorf("store: no pending request %d", i)
	}
	_, err := s.DecideNumber(ps[i].N, approve)
	return err
}

// Approved reports whether the user approved de-redacting the value with
// this marker ID to host at position.
func (s *Store) Approved(id, host, position string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.alike(id)
	return slices.ContainsFunc(s.approved, func(a Approval) bool { return a.asks(ids, host, position) })
}

// Register records an observation of value with type t and returns its
// marker. A value keeps the type of its first registration, so its marker
// never changes.
func (s *Store) Register(value string, t marker.Type, o Origin) (string, error) {
	if value == "" {
		return "", errors.New("store: empty value")
	}
	if !t.Valid() {
		return "", fmt.Errorf("store: invalid type %q", t)
	}
	id := s.minter.ID(value)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.byID[id]; ok {
		if e.Value != value {
			return "", errors.New("store: marker ID collision")
		}
		if o.InSandbox && !e.InSandbox {
			e.InSandbox = true
			s.dirty = true
		}
		e.earlier = false
		s.name(e, o)
		if e.Stale { // what these rules say of it counts, as if it were new
			e.Stale, e.Unmatched, e.Guess, e.Name = false, o.Unmatched, o.Guess, false
			e.Again, e.Kept = e.Again || !e.Kept, o.Kept || e.Kept && o.Unmatched
			s.learn(id)
		}
		if e.Guess && !o.Guess {
			e.Guess, e.Name, e.Again = false, false, e.Again || e.Name
			s.dirty = true
		}
		if ofAnother(e.Rule) && !ofAnother(o.Rule) && o.Rule != "" && !o.Unmatched { // a secret of its own
			e.Source, e.Ref, e.Rule = o.Source, o.Ref, o.Rule
			s.dirty = true
		}
		if e.Unmatched && !o.Unmatched && !e.Name {
			e.Unmatched = false
			s.learn(id)
		}
		user := o.Rule == "" || o.Rule == KeyRule // and not the search at the start, or a rule that knows the value
		if t == marker.Declared && (e.Type != marker.Declared && !e.Declared && !e.Name || user && !e.ByUser()) {
			// A declaration wins over an earlier rule's or response's
			// registration, as a matched one does over an unmatched one. The
			// user's wins over what the code has as a name (Words), too.
			e.Declared, e.Unmatched, e.Kept, e.Name = true, false, false, false
			e.Source, e.Ref, e.Rule, e.Key, e.Foreign = o.Source, o.Ref, o.Rule, o.Key, s.foreign(o)
			s.learn(id)
		}
		if !slices.Contains(e.Containers, s.container) {
			e.Containers = append(e.Containers, s.container)
			s.dirty = true
		}
		return e.Marker(), nil
	}
	e := &Entry{
		ID: id, Type: t, Value: value,
		Source: o.Source, Ref: o.Ref, Rule: o.Rule, InSandbox: o.InSandbox,
		Containers: []string{s.container}, Created: time.Now().UTC(), Unmatched: o.Unmatched,
		Settled: s.settled, Guess: o.Guess, Kept: o.Kept, Key: o.Key, Foreign: s.foreign(o),
	}
	s.byID[id] = e
	s.learn(id)
	return e.Marker(), nil
}

// Names tells the store what the code of the workspace has as names, with
// the type each would have as a secret. A value that nothing but guesses
// speak for (Origin.Guess) is Unmatched from then on, whatever guess finds
// it again: it is hidden where it was found, and the code stays as it is. So
// is one that isn't registered yet. The IDs of the values that were matched
// until now are returned.
//
// It is for the time before the sandbox starts, and does nothing after
// Settle. A value settled in an earlier run is left alone as well: the
// sandbox may have put it into the code itself, by its marker. Not one that
// other rules took for a secret then (SetRules): those did so with names of
// the code too, and would for good.
func (s *Store) Names(names map[string]marker.Type, o Origin) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settled || len(names) == 0 {
		return nil
	}
	var left []string
	for v, t := range names {
		id := s.minter.ID(v)
		e := s.byID[id]
		switch {
		case e == nil:
			e = &Entry{
				ID: id, Type: t, Value: v, Source: o.Source, Ref: o.Ref, Rule: o.Rule, Guess: true,
				Containers: []string{s.container}, Created: time.Now().UTC(),
			}
			s.byID[id] = e
		case e.Value != v:
			continue
		case e.Stale: // as if it weren't registered yet
			e.Stale, e.Guess = false, true
		case e.Settled && !e.Again || !e.Guess:
			continue
		case !e.Unmatched:
			left = append(left, id)
		}
		e.Name, e.Unmatched, e.Kept = true, true, false
	}
	s.anew()
	return left
}

// Words is Names for secrets that more than a guess speaks for, a password from .env
// that is a word: values are those that the code has as names. Each is Unmatched from
// then on, whoever finds it again, unless the user declared it. It is no name for Named:
// a rule that finds it hides it in all text.
func (s *Store) Words(values []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settled {
		return nil
	}
	var left []string
	for _, v := range values {
		e := s.byID[s.minter.ID(v)]
		if e == nil || e.Value != v || e.Stale || e.Unmatched || e.Settled && !e.Again || e.Everywhere > 0 || e.ByUser() || e.Rule == "vendor-key" {
			continue
		}
		e.Name, e.Unmatched, e.Kept = true, true, false
		left = append(left, e.ID)
	}
	if len(left) > 0 {
		s.anew()
	}
	return left
}

// Named reports whether value is a name in the code that nothing but
// guesses speak for (Names).
func (s *Store) Named(value string) bool {
	e, ok := s.Find(value)
	return ok && e.Name && e.Guess
}

// MatchEverywhere has the value with marker ID id matched in all text from
// now on, as how says, in every later run too, and reports whether that is
// new. It is for a value that the sandbox has put by its marker where no rule
// finds it, and whose place can't be told (Move). Only Exempt undoes it.
func (s *Store) MatchEverywhere(id string, how Matching) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[id]
	if !ok || e.Everywhere >= how {
		return false
	}
	e.Everywhere, e.Unmatched, e.Guess, e.Name, e.Stale, e.Kept = how, false, false, false, false, false
	s.unmove(id)
	s.learn(id)
	return true
}

// learn records that the value with marker ID id is new, or matched where
// it wasn't: matchers of known values take it up with the new version.
func (s *Store) learn(id string) {
	s.version++
	s.learned = append(s.learned, id)
	if e := s.byID[id]; e != nil { // none: a large value's (RegisterLarge)
		e.Learned = s.version
		if len(s.left) > 0 && !e.Unmatched && !e.Stale {
			delete(s.left, sha256.Sum256([]byte(e.Value)))
		}
	}
	s.dirty = true
}

// Since returns a copy of the entries learned after version v, and the
// version they go up to. It reports false when the store changed in another
// way since v: a value was taken out (Exempt).
func (s *Store) Since(v uint64) ([]Entry, uint64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if v < s.base || v > s.version {
		return nil, s.version, false
	}
	var out []Entry
	for _, id := range s.learned[v-s.base:] {
		if id == "" {
			continue
		}
		out = append(out, s.copyOf(s.byID[id]))
	}
	return out, s.version, true
}

// Settle marks every value as one the sandbox may hold the marker of, and
// every value registered from now on. The proxy calls it once the workspace
// is projected, before the sandbox starts.
func (s *Store) Settle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settled, s.began = true, time.Now().UTC()
	if s.ran.IsZero() {
		s.ran, s.watched, s.dirty = s.began, true, true
	}
	for _, e := range s.byID {
		if !e.Settled || e.Again {
			e.Settled, e.Again = true, false
			s.dirty = true
		}
	}
}

// Settled reports whether value is registered and settled, or the same password is in
// another form (ReadAs): the sandbox may have that marker.
func (s *Store) Settled(value string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.ContainsFunc(s.alike(s.minter.ID(value)), func(id string) bool { e := s.byID[id]; return e != nil && e.Settled })
}

// Find returns the entry that holds value, if it is registered.
func (s *Store) Find(value string) (Entry, bool) {
	e, ok := s.Lookup(s.minter.ID(value))
	return e, ok && e.Value == value
}

// Lookup returns the entry for a marker ID, in any container's scope.
func (s *Store) Lookup(id string) (Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.byID[id]
	if !ok {
		return Entry{}, false
	}
	return s.copyOf(e), true
}

// InScope returns the entry for a marker ID if it was issued in this store's
// container. Only such markers are ever de-redacted or resolved.
func (s *Store) InScope(id string) (Entry, bool) {
	e, ok := s.Lookup(id)
	if !ok || !slices.Contains(e.Containers, s.container) {
		return Entry{}, false
	}
	return e, true
}

// Registered reports whether id belongs to a registered marker. Only
// registered markers are exempt from detection.
func (s *Store) Registered(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.byID[id]
	return ok
}

// AddRelayed records the hash of signed or opaque content (a thinking block,
// an encrypted server-tool result) that the proxy relayed from Anthropic.
// Only such content goes back to Anthropic unscanned.
func (s *Store) AddRelayed(h [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.relayed[h]; !ok {
		s.relayed[h] = struct{}{}
		s.dirty = true
	}
}

// Relayed reports whether the proxy relayed content with hash h from Anthropic.
func (s *Store) Relayed(h [32]byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.relayed[h]
	return ok
}

// Version changes whenever a new value is registered.
func (s *Store) Version() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

// Entries returns a copy of every entry.
func (s *Store) Entries() []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Entry, 0, len(s.byID))
	for _, e := range s.byID {
		out = append(out, s.copyOf(e))
	}
	return out
}

// ContainerID returns the ID of the container this store serves.
func (s *Store) ContainerID() string { return s.container }

// Flush writes the store to disk if it changed. The write is atomic.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	entries := slices.AppendSeq(make([]*Entry, 0, len(s.byID)), maps.Values(s.byID))
	slices.SortFunc(entries, func(a, b *Entry) int { return strings.Compare(a.ID, b.ID) })
	plain, err := json.Marshal(contents{Rules: s.rules, Entries: entries, Relayed: sumsOf(s.relayed), Pending: s.pending, Approved: s.approved,
		Bindings: s.bindings, Exempt: sumsOf(s.exempt), Standins: s.standins, Aliases: s.aliases, Replaced: s.replaced(),
		KeyPairs: s.keyPairs, Signed: s.signed, Large: s.large, Sent: s.sent, Queued: s.queued, Ran: s.ran, Gone: s.gone, Watched: s.watched, Named: s.namedHosts(), Moved: s.movedValues(), Returned: s.returned})
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := append([]byte(fileMagic), nonce...)
	out = s.aead.Seal(out, nonce, plain, []byte(fileMagic))
	if err := statedir.Write(s.path, out, 0o600); err != nil {
		return fmt.Errorf("store: write: %w", err)
	}
	s.dirty = false
	return nil
}
