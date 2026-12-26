package sinkhole

import (
	"context"
	"net/netip"
	"testing"

	"redactproxy/internal/testkit"
)

// A program that fetches what its users name refuses addresses that aren't
// public: miniflux/v2 (every feed, by default), lobsters/lobsters,
// mastodon/mastodon, go-gitea/gitea (webhooks), epicweb-dev/epic-stack. In
// the sandbox every public name has an address of 198.18.0.0/15, which is
// for tests of networks (RFC 2544), so to them the whole internet is
// internal.
func TestPublicNamesHavePublicAddresses(t *testing.T) {
	h := start(t, Config{})
	as, err := h.resolver("udp").LookupNetIP(context.Background(), "ip4", "news.ycombinator.com")
	if err != nil || len(as) == 0 {
		t.Fatal(as, err)
	}
	testkit.Check(t, testkit.Wrong, !netip.MustParsePrefix("198.18.0.0/15").Contains(as[0].Unmap()), "news.ycombinator.com is %s", as[0])
}
