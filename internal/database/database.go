// Package database says what a database's address is, and keeps which ones the
// sandbox may reach because the user opened them (Book).
package database

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Kind is a database whose login the proxy does. No other is opened: there the
// sandbox would have to hold the password itself.
type Kind string

const (
	Postgres Kind = "PostgreSQL"
	MySQL    Kind = "MySQL"
	Redis    Kind = "Redis"
)

// ports are the ports that the databases listen on when nobody says otherwise.
var ports = map[Kind]uint16{Postgres: 5432, MySQL: 3306, Redis: 6379}

// Port is the port that k listens on when nobody says otherwise.
func (k Kind) Port() uint16 { return ports[k] }

// ByPort is the kind whose port this is, "" if it is no database's.
func ByPort(port uint16) Kind {
	for k, p := range ports {
		if p == port {
			return k
		}
	}
	return ""
}

// Local is the host of an address on the user's own computer, whatever a file calls that.
const Local = "localhost"

// LocalNames are the names that programs have for it.
var LocalNames = []string{Local, "127.0.0.1", "::1", "0.0.0.0", DockersName}

// IsLocal reports whether host is the computer that a program runs on. The sandbox is
// another one, but its files are the user's.
func IsLocal(host string) bool {
	a, err := netip.ParseAddr(host)
	return slices.Contains(LocalNames, host) || err == nil && (a.IsLoopback() || a.IsUnspecified())
}

// Host is host as an Address has it.
func Host(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	if IsLocal(host) {
		return Local
	}
	return host
}

// Address is where a database is.
type Address struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

// String is the address as the console takes it.
func (a Address) String() string { return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))) }
