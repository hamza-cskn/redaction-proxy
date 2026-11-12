// Package firewall installs the rules of the proxy's own network namespace
// and the routes of the agent's (docs/network.md). The agent's routes send
// every packet to the proxy. There, what arrives from the agent is
// redirected: DNS to the sinkhole, the reserved address to the proxy's own
// endpoints, all other TCP to the gateway. Nothing is forwarded, and nothing
// else reaches the proxy's listeners. IPv6 is not redirected (D-88): the
// agent's network has none, and from elsewhere it is dropped.
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Config names what the rules match and the ports they redirect to.
type Config struct {
	Interface   string     // where the agent's packets arrive
	Service     netip.Addr // the reserved address the agent dials for the proxy's own endpoints
	Ports       []uint16   // those endpoints' ports
	DNSPort     uint16     // the sinkhole
	GatewayPort uint16     // the gateway
	// HostPort, if set, is the listener published on the host's loopback
	// (console, UI face). It is open on the proxy's other network only,
	// never to the agent.
	HostPort uint16
}

const (
	chain   = "REDACTPROXY"
	forward = "REDACTPROXY_FORWARD"
)

// rules are one chain of ours and the built-in chain that jumps to it.
type rules struct {
	hook, chain string
	rules       []string
}

// The rules are written as iptables-save prints them, so Apply can check
// that exactly these are in force.
func (c Config) nat() []rules {
	r := []string{
		"! -i " + c.Interface + " -j RETURN",
		fmt.Sprintf("-p udp -m udp --dport 53 -j REDIRECT --to-ports %d", c.DNSPort),
		fmt.Sprintf("-p tcp -m tcp --dport 53 -j REDIRECT --to-ports %d", c.DNSPort),
	}
	for _, p := range c.Ports {
		r = append(r, fmt.Sprintf("-d %s/32 -p tcp -m tcp --dport %d -j REDIRECT --to-ports %d", c.Service, p, p))
	}
	return []rules{{"PREROUTING", chain, append(r, fmt.Sprintf("-p tcp -j REDIRECT --to-ports %d", c.GatewayPort))}}
}

// filter: the listeners take the connections the nat rules redirected and
// nothing else, so they are closed to the proxy's other network and to an
// agent dialling the proxy's own address. Answers to the proxy's own
// connections pass.
func (c Config) filter(v6 bool) []rules {
	in := []string{"-i lo -j ACCEPT", "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"}
	if v6 {
		in = append(in, "-p ipv6-icmp -j ACCEPT") // neighbour discovery, for the proxy's own IPv6
	} else {
		in = append(in, "-i "+c.Interface+" -m conntrack --ctstate DNAT -j ACCEPT")
		if c.HostPort != 0 {
			in = append(in, fmt.Sprintf("! -i %s -p tcp -m tcp --dport %d -j ACCEPT", c.Interface, c.HostPort))
		}
	}
	return []rules{{"INPUT", chain, append(in, "-j DROP")}, {"FORWARD", forward, []string{"-j DROP"}}}
}

func table(name string, sets []rules) string {
	var b strings.Builder
	b.WriteString("*" + name + "\n")
	for _, s := range sets {
		b.WriteString(":" + s.chain + " - [0:0]\n")
	}
	for _, s := range sets {
		b.WriteString("-I " + s.hook + " 1 -j " + s.chain + "\n")
	}
	for _, s := range sets {
		for _, r := range s.rules {
			b.WriteString("-A " + s.chain + " " + r + "\n")
		}
	}
	return b.String() + "COMMIT\n"
}

// IPv4 is the iptables-restore input for IPv4.
func (c Config) IPv4() string {
	return table("nat", c.nat()) + table("filter", c.filter(false))
}

// IPv6 is the ip6tables-restore input.
func (c Config) IPv6() string {
	return table("filter", c.filter(true))
}

// Runner runs a command with stdin and returns its combined output.
type Runner func(stdin, name string, args ...string) ([]byte, error)

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// Apply installs the rules and checks that they are in force: the jump to
// each chain must be the first rule of its built-in chain, once, and the
// chain must hold exactly the rules written. Anything else is an error, and
// the proxy doesn't start (fail closed).
func Apply(c Config, run Runner) error {
	if !ifaceRE.MatchString(c.Interface) || !c.Service.Is4() || c.DNSPort == 0 || c.GatewayPort == 0 || slices.Contains(c.Ports, 0) {
		return errors.New("firewall: the interface, an IPv4 service address and every port must be set")
	}
	for _, s := range []struct{ tool, rules string }{{"iptables-restore", c.IPv4()}, {"ip6tables-restore", c.IPv6()}} {
		if out, err := run(s.rules, s.tool, "--noflush"); err != nil {
			return fmt.Errorf("firewall: %s: %v: %s", s.tool, err, strings.TrimSpace(string(out)))
		}
	}
	checks := []struct {
		tool   string
		tables map[string][]rules
	}{
		{"iptables-save", map[string][]rules{"nat": c.nat(), "filter": c.filter(false)}},
		{"ip6tables-save", map[string][]rules{"filter": c.filter(true)}},
	}
	for _, s := range checks {
		out, err := run("", s.tool)
		if err != nil {
			return fmt.Errorf("firewall: %s: %v: %s", s.tool, err, strings.TrimSpace(string(out)))
		}
		saved := parseSave(string(out))
		for name, want := range s.tables {
			if err := verify(saved[name], want); err != nil {
				return fmt.Errorf("firewall: %s table %s: %v", s.tool, name, err)
			}
		}
	}
	return nil
}

// parseSave returns each table's rules ("-A …" lines) from iptables-save
// output.
func parseSave(out string) map[string][]string {
	tables := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "*"):
			cur = line[1:]
			tables[cur] = []string{}
		case strings.HasPrefix(line, "-A ") && cur != "":
			tables[cur] = append(tables[cur], line)
		}
	}
	return tables
}

func verify(saved []string, sets []rules) error {
	if saved == nil {
		return errors.New("missing")
	}
	for _, s := range sets {
		var hook, ours, want []string
		for _, r := range saved {
			switch {
			case strings.HasPrefix(r, "-A "+s.hook+" "):
				hook = append(hook, r)
			case strings.HasPrefix(r, "-A "+s.chain+" "):
				ours = append(ours, r)
			}
		}
		jump := "-A " + s.hook + " -j " + s.chain
		if len(hook) == 0 || hook[0] != jump || slices.Index(hook[1:], jump) >= 0 {
			return errors.New("the jump to " + s.chain + " is not the first " + s.hook + " rule, exactly once")
		}
		for _, r := range s.rules {
			want = append(want, "-A "+s.chain+" "+r)
		}
		if !slices.Equal(ours, want) {
			return fmt.Errorf("%s holds %q, want %q", s.chain, ours, want)
		}
	}
	return nil
}

// route is one line of "ip -4 route show".
type route struct{ dst, dev string }

func parseRoutes(out string) ([]route, error) {
	var rs []route
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		i := slices.Index(f, "dev")
		if i < 1 || i+1 >= len(f) {
			return nil, fmt.Errorf("firewall: route %q names no interface", strings.TrimSpace(line))
		}
		rs = append(rs, route{f[0], f[i+1]})
	}
	return rs, nil
}

// AgentInterface finds the interface the agent's packets arrive on in the
// proxy's routes ("ip -4 route show"). The proxy is on two networks: the
// one with the default route faces out, the other one faces the agent. The
// interfaces' names don't tell: Docker's order is not fixed.
func AgentInterface(routes string) (string, error) {
	rs, err := parseRoutes(routes)
	if err != nil {
		return "", err
	}
	var out string
	var others []string
	for _, r := range rs {
		if r.dst == "default" {
			out = r.dev
		}
	}
	for _, r := range rs {
		if r.dev != out && !slices.Contains(others, r.dev) {
			others = append(others, r.dev)
		}
	}
	if out == "" || len(others) != 1 {
		return "", fmt.Errorf("firewall: the proxy needs a default route and one other network; its routes are on %q and %q", out, others)
	}
	return others[0], nil
}

// Routes replaces the IPv4 routes of the agent's namespace with two: the
// proxy is on the link, and everything else goes through the proxy. It
// runs in that namespace with NET_ADMIN, which the agent never has, so the
// agent can't change them. The routes are read back: anything else is an
// error, and the launcher stops the sandbox (fail closed).
func Routes(via netip.Addr, run Runner) error {
	if !via.Is4() {
		return errors.New("firewall: the proxy's address must be IPv4")
	}
	ip := func(args ...string) (string, error) {
		out, err := run("", "ip", append([]string{"-4", "route"}, args...)...)
		if err != nil {
			return "", fmt.Errorf("firewall: ip route %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	out, err := ip("show")
	if err != nil {
		return err
	}
	rs, err := parseRoutes(out)
	if err != nil {
		return err
	}
	if len(rs) == 0 || slices.ContainsFunc(rs, func(r route) bool { return r.dev != rs[0].dev }) {
		return fmt.Errorf("firewall: the agent needs exactly one network; its routes are %q", strings.TrimSpace(out))
	}
	dev := rs[0].dev
	// The default route first: it goes through an address the others reach.
	for _, def := range []bool{true, false} {
		for _, r := range rs {
			if (r.dst == "default") != def {
				continue
			}
			if _, err := ip("del", r.dst, "dev", dev); err != nil {
				return err
			}
		}
	}
	want := [][]string{{via.String(), "dev", dev, "scope", "link"}, {"default", "via", via.String(), "dev", dev}}
	for _, r := range want {
		if _, err := ip(append([]string{"add"}, r...)...); err != nil {
			return err
		}
	}
	if out, err = ip("show"); err != nil {
		return err
	}
	var got, exp []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	for _, r := range want {
		exp = append(exp, strings.Join(r, " "))
	}
	slices.Sort(got)
	slices.Sort(exp)
	if !slices.Equal(got, exp) {
		return fmt.Errorf("firewall: the agent's routes are %q, want %q", got, exp)
	}
	return nil
}
