// Package firewall installs the rules of the network namespace the proxy
// and the agent share (design §3.1). The agent's outbound TCP goes to the
// gateway and its DNS to the sinkhole; everything else is rejected. The
// proxy's own traffic carries a packet mark (SO_MARK) and passes. IPv6 is
// rejected, not redirected (D-88): the sinkhole never answers AAAA, so only
// IPv6 literals would use it.
package firewall

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Config names the mark and the ports the rules redirect to.
type Config struct {
	Mark        uint32 // the proxy's own traffic
	DNSPort     uint16 // the sinkhole, on 127.0.0.1
	GatewayPort uint16 // the gateway, on 127.0.0.1
}

const chain = "REDACTPROXY"

// The rules are written as iptables-save prints them, so Apply can check
// that exactly these are in force.
func (c Config) natRules() []string {
	return []string{
		fmt.Sprintf("-A %s -m mark --mark %#x -j RETURN", chain, c.Mark),
		// DNS first, so even a query to a loopback resolver (Docker's
		// 127.0.0.11) reaches the sinkhole.
		fmt.Sprintf("-A %s -p udp -m udp --dport 53 -j REDIRECT --to-ports %d", chain, c.DNSPort),
		fmt.Sprintf("-A %s -p tcp -m tcp --dport 53 -j REDIRECT --to-ports %d", chain, c.DNSPort),
		fmt.Sprintf("-A %s -o lo -j RETURN", chain),
		fmt.Sprintf("-A %s -p tcp -j REDIRECT --to-ports %d", chain, c.GatewayPort),
	}
}

// filterRules: marked and loopback traffic pass, and so do the packets the
// nat rules redirected. Those can't be told by "-o lo": the output
// interface is matched as routed before the redirect, so they still show
// the original one.
func (c Config) filterRules(reject string, redirects bool) []string {
	rules := []string{
		fmt.Sprintf("-A %s -m mark --mark %#x -j ACCEPT", chain, c.Mark),
		fmt.Sprintf("-A %s -o lo -j ACCEPT", chain),
	}
	if redirects {
		rules = append(rules, fmt.Sprintf("-A %s -m conntrack --ctstate DNAT -j ACCEPT", chain))
	}
	return append(rules, fmt.Sprintf("-A %s -j REJECT --reject-with %s", chain, reject))
}

func table(name string, rules []string) string {
	return "*" + name + "\n:" + chain + " - [0:0]\n-I OUTPUT 1 -j " + chain + "\n" + strings.Join(rules, "\n") + "\nCOMMIT\n"
}

// IPv4 is the iptables-restore input for IPv4.
func (c Config) IPv4() string {
	return table("nat", c.natRules()) + table("filter", c.filterRules("icmp-port-unreachable", true))
}

// IPv6 is the ip6tables-restore input: everything not marked or on the
// loopback interface is rejected.
func (c Config) IPv6() string {
	return table("filter", c.filterRules("icmp6-port-unreachable", false))
}

// Runner runs a command with stdin and returns its combined output.
type Runner func(stdin, name string, args ...string) ([]byte, error)

// Apply installs the rules and checks that they are in force: the jump to
// the chain must be the first OUTPUT rule of each table, once, and the
// chain must hold exactly the rules written. Anything else is an error, and
// the proxy doesn't start (fail closed).
func Apply(c Config, run Runner) error {
	if c.Mark == 0 || c.DNSPort == 0 || c.GatewayPort == 0 {
		return errors.New("firewall: the mark and both ports must be set")
	}
	for _, s := range []struct{ tool, rules string }{{"iptables-restore", c.IPv4()}, {"ip6tables-restore", c.IPv6()}} {
		if out, err := run(s.rules, s.tool, "--noflush"); err != nil {
			return fmt.Errorf("firewall: %s: %v: %s", s.tool, err, strings.TrimSpace(string(out)))
		}
	}
	checks := []struct {
		tool   string
		tables map[string][]string
	}{
		{"iptables-save", map[string][]string{"nat": c.natRules(), "filter": c.filterRules("icmp-port-unreachable", true)}},
		{"ip6tables-save", map[string][]string{"filter": c.filterRules("icmp6-port-unreachable", false)}},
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

func verify(rules, want []string) error {
	if rules == nil {
		return errors.New("missing")
	}
	var output, ours []string
	for _, r := range rules {
		switch {
		case strings.HasPrefix(r, "-A OUTPUT "):
			output = append(output, r)
		case strings.HasPrefix(r, "-A "+chain+" "):
			ours = append(ours, r)
		}
	}
	jump := "-A OUTPUT -j " + chain
	if len(output) == 0 || output[0] != jump || slices.Index(output[1:], jump) >= 0 {
		return errors.New("the jump to " + chain + " is not the first OUTPUT rule, exactly once")
	}
	if !slices.Equal(ours, want) {
		return fmt.Errorf("%s holds %q, want %q", chain, ours, want)
	}
	return nil
}
