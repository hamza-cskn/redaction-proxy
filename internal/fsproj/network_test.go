package fsproj

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// A list of networks is one in the sandbox too, and comes back as it was:
// the lines are plausible/analytics' (its priv/ip/iana-*-special-registry.csv,
// split at the slash while lib/ip/tools.ex compiles), pglombardo/
// PasswordPusher's (lib/password_pusher/trusted_proxies.rb) and
// paperless-ngx's (src/paperless/network.py).
func TestNetworkListsRoundTrip(t *testing.T) {
	lists := map[string]string{
		"priv/ip/registry.csv": "10.0.0.0/8,Private-Use,[RFC 1918]\n100.64.0.0/10,Shared Address Space,[RFC 6598]\n169.254.0.0/16,Link Local,[RFC 3927]\n" +
			"172.16.0.0/12,Private-Use,[RFC 1918]\n192.168.0.0/16,Private-Use,[RFC 1918]\n2001::/23,IETF Protocol Assignments,[RFC 2928]\n" +
			"2001::/32,TEREDO,[RFC 4380]\n2001:3::/32,AMT,[RFC 7450]\n2001:db8::/32,Documentation,[RFC 3849]\nfc00::/7,Unique-Local,[RFC 4193]\n",
		"lib/trusted_proxies.rb": "DEFAULTS = %w[\n  127.0.0.0/8\n  ::1\n  10.0.0.0/8\n  172.16.0.0/12\n  192.168.0.0/16\n  169.254.0.0/16\n  100.64.0.0/10\n  fc00::/7\n  fe80::/10\n]\n",
		"src/network.py":         "NETWORKS = (\n    ipaddress.ip_network(\"100.64.0.0/10\"),\n    ipaddress.ip_network(\"64:ff9b::/96\"),\n)\n",
	}
	r := newRig(t, true, lists)
	nets := func(text string) (out []netip.Prefix) {
		for _, f := range strings.FieldsFunc(text, func(c rune) bool { return strings.ContainsRune(" ,\"()\n", c) }) {
			if strings.Contains(f, "/") {
				p, err := netip.ParsePrefix(f)
				if err != nil || p != p.Masked() {
					t.Errorf("%q is no network (%v)", f, err)
				}
				out = append(out, p)
			}
		}
		return out
	}
	for f, real := range lists {
		got := r.readProj(f)
		for _, v := range []string{"10.0.0.0", "100.64.0.0", "169.254.0.0", "172.16.0.0", "192.168.0.0", "2001::/", "2001:3::", "fc00::", "fe80::", "64:ff9b::"} {
			// Not in the middle of another one: a stand-in can be 5172:fc00::/23.
			if regexp.MustCompile(`(?:^|[^0-9a-f:.])` + regexp.QuoteMeta(v)).MatchString(got) {
				t.Errorf("%s shows %s:\n%s", f, v, got)
			}
		}
		was, now := nets(real), nets(got)
		if len(was) != len(now) {
			t.Fatalf("%s: %d networks became %d:\n%s", f, len(was), len(now), got)
		}
		seen := map[netip.Prefix]bool{}
		for i := range now {
			if now[i].Bits() != was[i].Bits() || seen[now[i]] {
				t.Errorf("%s: %s became %s, of another size or a second time", f, was[i], now[i])
			}
			seen[now[i]] = true
		}
	}

	// The sandbox sorts the list and adds a network of the project: every
	// line has its own network again.
	lines := strings.SplitAfter(strings.TrimSuffix(r.readProj("priv/ip/registry.csv"), "\n"), "\n")
	real := strings.SplitAfter(strings.TrimSuffix(lists["priv/ip/registry.csv"], "\n"), "\n")
	swap := func(l []string) string { l[0], l[6], l[8] = l[8], l[0], l[6]; return strings.Join(l, "") + "\n" }
	r.sandboxWrite("priv/ip/registry.csv", swap(lines))
	if got, want := r.readReal("priv/ip/registry.csv"), swap(real); got != want {
		t.Errorf("the list on the real disk:\n%s\nwant:\n%s", got, want)
	}
	// A new file gets the real networks, as it gets real addresses.
	r.sandboxWrite("config/nginx.conf", "allow "+strings.Join(strings.Fields(r.readProj("lib/trusted_proxies.rb"))[2:], ";\nallow "))
	if got, want := r.readReal("config/nginx.conf"), "allow "+strings.Join(strings.Fields(lists["lib/trusted_proxies.rb"])[2:], ";\nallow "); got != want {
		t.Errorf("a new file on the real disk:\n%s\nwant:\n%s", got, want)
	}
}
