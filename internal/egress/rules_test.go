package egress

import (
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

func rulesFor(t *testing.T, mode gateway.Mode) *rules {
	t.Helper()
	p, err := gateway.ParsePolicy(gateway.PolicyConfig{Mode: mode})
	if err != nil {
		t.Fatal(err)
	}
	return newRules(p, nil)
}

var (
	ghFile     = store.Entry{Type: marker.Token, Source: store.SourceFile, Rule: "github-token"}
	ghRepo     = store.Entry{Type: marker.Token, Source: store.SourceSandbox, Rule: "github-token", InSandbox: true}
	unbound    = store.Entry{Type: marker.Password, Source: store.SourceFile, Rule: "assignment"}
	issued     = store.Entry{Type: marker.Token, Source: store.SourceResponse, Ref: "api.test", Rule: "set-cookie"}
	email      = store.Entry{Type: marker.Email, Source: store.SourceSandbox, InSandbox: true}
	emailFile  = store.Entry{Type: marker.Email, Source: store.SourceFile}
	internalIP = store.Entry{Type: marker.IP, Source: store.SourceSandbox, InSandbox: true, Rule: "ipv4"}
)

func TestMarkerRules(t *testing.T) {
	type c struct {
		e     store.Entry
		host  string
		pos   Position
		allow bool
		queue bool
		warn  bool
	}
	check := func(r *rules, cases []c) {
		t.Helper()
		for _, x := range cases {
			v := r.marker(x.e, x.host, x.pos)
			if v.allow != x.allow || v.queue != x.queue || v.warn != x.warn {
				t.Errorf("%s marker (%s/%s) to %s at %s: got %+v, want allow=%v queue=%v warn=%v",
					r.mode, x.e.Type, x.e.Rule, x.host, x.pos, v, x.allow, x.queue, x.warn)
			}
			if v.reason == "" && !v.allow {
				t.Errorf("a denial without a reason")
			}
		}
	}
	check(rulesFor(t, gateway.ModeDefault), []c{
		// Personal data is never de-redacted (R6), in any position.
		{e: email, host: "api.test", pos: PosAuth},
		{e: email, host: "api.test", pos: PosBody},
		// Trusted hosts get markers anywhere; a body is logged as a warning.
		{e: unbound, host: "api.test", pos: PosAuth, allow: true},
		{e: unbound, host: "api.test", pos: PosHeader, allow: true},
		{e: unbound, host: "api.test", pos: PosURL, allow: true},
		{e: unbound, host: "api.test", pos: PosBody, allow: true, warn: true},
		{e: internalIP, host: "api.test", pos: PosBody, allow: true, warn: true},
		// Public surfaces: header/auth positions only.
		{e: ghFile, host: "api.github.com", pos: PosAuth, allow: true},
		{e: ghFile, host: "api.github.com", pos: PosBody, queue: true},
		{e: ghFile, host: "gist.github.com", pos: PosURL, queue: true},
		{e: unbound, host: "hooks.slack.com", pos: PosHeader, queue: true},
	})
	check(rulesFor(t, gateway.ModeParanoid), []c{
		// A provider's secret goes to the provider, in the auth field.
		{e: ghFile, host: "api.github.com", pos: PosAuth, allow: true},
		{e: ghFile, host: "github.com", pos: PosAuth, allow: true},
		{e: ghFile, host: "api.github.com", pos: PosBody, queue: true},
		{e: ghFile, host: "gitlab.com", pos: PosAuth, queue: true},
		{e: ghFile, host: "github.com.evil.test", pos: PosAuth, queue: true},
		// A session secret goes back to the host that issued it (§7).
		{e: issued, host: "api.test", pos: PosAuth, allow: true},
		{e: issued, host: "other.test", pos: PosAuth, queue: true},
		{e: issued, host: "api.test", pos: PosBody, queue: true},
		// Without a binding, the first use waits for approval (D-53).
		{e: unbound, host: "api.test", pos: PosAuth, queue: true},
		{e: email, host: "api.test", pos: PosAuth},
	})
}

func TestRealValueRules(t *testing.T) {
	for _, mode := range []gateway.Mode{gateway.ModeDefault, gateway.ModeParanoid} {
		r := rulesFor(t, mode)
		for _, x := range []struct {
			e     store.Entry
			host  string
			pos   Position
			allow bool
			queue bool
		}{
			// The sandbox holds these only as markers: a real one slipped through.
			{e: ghFile, host: "api.github.com", pos: PosAuth},
			{e: issued, host: "api.test", pos: PosAuth},
			{e: emailFile, host: "api.test", pos: PosBody},
			// Repo secrets (class 3) leave only to their own host and field.
			{e: ghRepo, host: "api.github.com", pos: PosAuth, allow: true},
			{e: ghRepo, host: "api.test", pos: PosAuth, queue: true},
			{e: ghRepo, host: "api.github.com", pos: PosBody, queue: true},
			{e: internalIP, host: "api.test", pos: PosBody, queue: true},
			// Personal data the sandbox holds in its own files.
			{e: email, host: "api.test", pos: PosBody, allow: true},
		} {
			v := r.real(x.e, x.host, x.pos)
			if v.allow != x.allow || v.queue != x.queue {
				t.Errorf("%s: real %s/%s to %s at %s: got %+v", mode, x.e.Type, x.e.Rule, x.host, x.pos, v)
			}
		}
	}
}

func TestApprovedBindings(t *testing.T) {
	p, _ := gateway.ParsePolicy(gateway.PolicyConfig{Mode: gateway.ModeParanoid})
	e := unbound
	e.ID = "0123456789abcdef0123456789abcdef"
	r := newRules(p, func(id, host string, pos Position) bool {
		return id == e.ID && host == "api.test" && pos == PosAuth
	})
	if v := r.marker(e, "api.test", PosAuth); !v.allow {
		t.Fatalf("approved binding not applied: %+v", v)
	}
	if v := r.marker(e, "api.test", PosBody); v.allow {
		t.Fatal("an approval for one field allowed another")
	}
	email := email
	email.ID = e.ID
	if v := r.marker(email, "api.test", PosAuth); v.allow {
		t.Fatal("an approval de-redacted personal data")
	}
}
