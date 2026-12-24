package database

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A database on the user's own computer listens on that one's loopback, and the sandbox has
// a loopback of its own. Three pieces bring them together, and nothing is published on an
// address that another container or the network has:
//
//   - In the sandbox, Listen takes connections on the same port of the sandbox's loopback
//     and hands them to the proxy, at Inside. It listens only while the database answers. So
//     a program finds what it finds on the user's computer: nobody there while the database
//     is off, and then the database. Only the first that comes after the database stopped is
//     let in still, and gets nothing: by it the proxy finds out. While it is off a program
//     can also have one of its own on that port, and keeps it.
//   - The proxy judges the connection like any other to a database (gateway).
//   - The launcher runs on the user's computer as long as the sandbox does, and dials the
//     port there (Relay). Where Docker runs in a virtual machine no socket leads out of it,
//     but a name does (Computer.Dial).

// Inside is where Listen finds the proxy: an address of the sandbox's network that nobody
// has.
var Inside = netip.MustParseAddr("192.0.2.2")

// PortsPort is where it says which ports to have.
const PortsPort = 1

// Socket is where the launcher takes the proxy's connections, in the state directory.
const Socket = "databases.sock"

// DockersName is the name that Docker Desktop has in its containers for the computer it runs
// on. Another Docker asks the network's DNS for it, as for any name.
const DockersName = "host.docker.internal"

// Computer is the user's, for the proxy: Dial connects to a port of its loopback.
type Computer struct {
	Socket string // Relay's
	// Name is DockersName where Docker runs in a virtual machine. Elsewhere it is "": what
	// the network's DNS says for it is not the user's computer, and would get a password as
	// if it were.
	Name string
	Net  func(ctx context.Context, network, addr string) (net.Conn, error)
}

var errRefused = errors.New("nothing answers there")

// Dial connects to port, by the launcher or, where that can't be asked, by Name.
func (h Computer) Dial(ctx context.Context, port uint16) (net.Conn, error) {
	c, err := h.Net(ctx, "unix", h.Socket)
	if err != nil && h.Name != "" {
		return h.Net(ctx, "tcp", net.JoinHostPort(h.Name, strconv.Itoa(int(port))))
	} else if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	said := make([]byte, 1)
	if _, err = c.Write([]byte{byte(port >> 8), byte(port)}); err == nil {
		_, err = io.ReadFull(c, said)
	}
	if !stop() || err != nil || said[0] != '+' {
		c.Close()
		return nil, errRefused
	}
	return c, nil
}

// Relay is the launcher's side: it connects whoever comes on the socket in dir to the port
// that they name, on this computer's loopback, if may says so. Only the proxy has the
// directory.
func Relay(dir string, may func(port uint16) bool) (io.Closer, error) {
	socket := filepath.Join(dir, Socket)
	os.Remove(socket) // of a launch that was cut off
	l, err := net.Listen("unix", socket)
	if err != nil { // its path has room for about 100 bytes: Linux has a short name for each open directory
		d, derr := os.Open(dir)
		if derr != nil {
			return nil, err
		}
		defer d.Close()
		if l, derr = net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/%s", d.Fd(), Socket)); derr != nil {
			return nil, err
		}
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	go serve(l, func(c net.Conn) {
		b := make([]byte, 2)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		c.SetReadDeadline(time.Time{})
		port := uint16(b[0])<<8 | uint16(b[1])
		if !may(port) {
			return
		}
		up, err := dialLoopback(port)
		if err != nil {
			return
		}
		defer up.Close()
		if _, err := c.Write([]byte("+")); err == nil {
			join(c, up)
		}
	})
	return l, nil
}

// dialLoopback connects to port on this computer: a program that says "localhost" tries both
// addresses too.
func dialLoopback(port uint16) (c net.Conn, err error) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		if c, err = net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 5*time.Second); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// serve hands each connection of l to do, and closes it after, until l is closed.
func serve(l net.Listener, do func(net.Conn)) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			time.Sleep(50 * time.Millisecond) // too many files are open, perhaps
			continue
		}
		go func() {
			defer c.Close()
			do(c)
		}()
	}
}

// join copies both ways until both sides are done.
func join(a, b net.Conn) {
	one := func(to, from net.Conn) {
		io.Copy(to, from)
		if cw, ok := to.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}
	done := make(chan struct{})
	go func() { one(a, b); close(done) }()
	one(b, a)
	<-done
}

// turned tells who follows that the ports may have changed. b.mu is held.
func (b *Book) turned() {
	close(b.turn)
	b.turn = make(chan struct{})
}

// Dial connects to a port of the user's computer. One that doesn't answer any more is asked
// again by Watch, and no connection is taken for it until then.
func (b *Book) Dial(ctx context.Context, port uint16) (net.Conn, error) {
	c, err := b.cfg.Dial(ctx, port)
	if err != nil {
		b.answers(port, false)
		return nil, err
	}
	return &unheard{Conn: c, gone: func() { b.answers(port, false) }}, nil
}

// unheard is a connection of which nothing has come yet. One that ends so has nobody behind
// it: where a container's port is published, Docker takes the connection for a database that
// isn't up.
type unheard struct {
	net.Conn
	gone func()
}

func (u *unheard) Read(b []byte) (int, error) {
	n, err := u.Conn.Read(b)
	if gone := u.gone; gone != nil && (n > 0 || err != nil) {
		if u.gone = nil; n == 0 && errors.Is(err, io.EOF) {
			gone()
		}
	}
	return n, err
}

func (u *unheard) CloseWrite() error {
	if cw, ok := u.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (b *Book) answers(port uint16, up bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.up[port] != up {
		b.up[port] = up
		b.turned()
	}
}

// ports returns the ports of the user's computer that are open, those that answer or those
// that don't, and the channel that is closed when that changes.
func (b *Book) ports(up bool) (out []uint16, turn <-chan struct{}) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, a := range b.open {
		if a.Host == Local && b.up[a.Port] == up {
			out = append(out, a.Port)
		}
	}
	slices.Sort(out)
	return out, b.turn
}

// Watch asks the databases on the user's computer that don't answer, each cfg.Every, until
// ctx is done. One that does isn't asked again: MySQL counts who comes and says nothing.
func (b *Book) Watch(ctx context.Context) {
	for ctx.Err() == nil {
		silent, turn := b.ports(false)
		for _, port := range silent {
			if b.asks(ctx, port) {
				b.answers(port, true)
			}
		}
		if len(silent) > 0 {
			turn = nil // it was asked just now
		}
		select {
		case <-ctx.Done():
		case <-turn:
		case <-time.After(b.cfg.Every):
		}
	}
}

// Look asks whether the database at a, on the user's computer, still answers. A program that
// connects and says nothing, as one that waits for the database does, asks just that.
func (b *Book) Look(a Address) {
	if a.Host == Local && !b.asks(context.Background(), a.Port) {
		b.answers(a.Port, false)
	}
}

// asks reports whether something listens at port: it takes a connection and keeps it.
func (b *Book) asks(ctx context.Context, port uint16) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := b.cfg.Dial(ctx, port)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, err := c.Read(make([]byte, 1))
	return n > 0 || errors.Is(err, os.ErrDeadlineExceeded)
}

// Follow tells Listen, on c, which ports to have, now and at each change, until c ends.
func (b *Book) Follow(c net.Conn) {
	defer c.Close()
	if b == nil {
		return
	}
	gone := make(chan struct{})
	go func() { io.Copy(io.Discard, c); close(gone) }()
	for last := "-"; ; {
		ports, turn := b.ports(true)
		line := ""
		for _, p := range ports {
			line += fmt.Sprintf("%d ", p)
		}
		if line != last {
			c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := fmt.Fprintln(c, line); err != nil {
				return
			}
			last = line
		}
		select {
		case <-turn:
		case <-gone:
			return
		}
	}
}

// Listen runs in the sandbox until ctx is done. It has the ports there that the proxy names,
// each with what is behind it on the user's computer. dial connects to the proxy, and on is
// net.Listen.
func Listen(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), on func(network, addr string) (net.Listener, error)) {
	to := func(port uint16) (net.Conn, error) {
		return dial(ctx, "tcp", netip.AddrPortFrom(Inside, port).String())
	}
	sets := make(chan map[uint16]bool)
	tell := func(s map[uint16]bool) {
		select {
		case sets <- s:
		case <-ctx.Done():
		}
	}
	go func() {
		for ctx.Err() == nil {
			if c, err := to(PortsPort); err == nil {
				stop := context.AfterFunc(ctx, func() { c.Close() })
				for lines := bufio.NewScanner(c); lines.Scan(); {
					ports := map[uint16]bool{}
					for _, f := range strings.Fields(lines.Text()) {
						if n, err := strconv.ParseUint(f, 10, 16); err == nil {
							ports[uint16(n)] = true
						}
					}
					tell(ports)
				}
				stop()
				c.Close()
			}
			tell(nil) // no proxy, no database
			pause(ctx, time.Second)
		}
	}()
	want, have := map[uint16]bool{}, map[uint16][]net.Listener{}
	again := time.NewTicker(time.Second) // a port that a program here has now may be free later
	defer again.Stop()
	for {
		for port, ls := range have {
			if !want[port] {
				for _, l := range ls {
					l.Close()
				}
				delete(have, port)
			}
		}
		for port := range want {
			if have[port] == nil {
				have[port] = listen(on, port, func(c net.Conn) {
					if up, err := to(port); err == nil {
						defer up.Close()
						join(c, up)
					}
				})
			}
		}
		select {
		case want = <-sets:
		case <-again.C:
		case <-ctx.Done():
			for _, ls := range have {
				for _, l := range ls {
					l.Close()
				}
			}
			return
		}
	}
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// SocketDir is where Debian's MySQL has its socket. Only root can make it.
const SocketDir = "/run/mysqld"

// mysqlSockets are where MySQL's clients, PHP's too, look for a server at "localhost":
// Debian's, and those that are compiled as MySQL's source has it.
var mysqlSockets = []string{SocketDir + "/mysqld.sock", "/tmp/mysql.sock"}

// listen takes connections at port of the loopback, under both of its addresses. If a
// program has the port under one, it keeps it under both.
func listen(on func(network, addr string) (net.Listener, error), port uint16, do func(net.Conn)) (ls []net.Listener) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		l, err := on("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err == nil {
			ls = append(ls, l)
		} else if host == "127.0.0.1" || errors.Is(err, syscall.EADDRINUSE) {
			for _, l := range ls {
				l.Close()
			}
			return nil
		} // no IPv6
	}
	if port == MySQL.Port() {
		for _, socket := range mysqlSockets {
			// One that nobody listens on is left of a helper that was killed.
			if c, err := net.Dial("unix", socket); err == nil {
				c.Close()
			} else if fi, _ := os.Lstat(socket); errors.Is(err, syscall.ECONNREFUSED) && fi != nil && fi.Mode()&os.ModeSocket != 0 {
				os.Remove(socket)
			}
			if l, err := on("unix", socket); err == nil { // else a server of the sandbox's own has it
				ls = append(ls, l)
			}
		}
	}
	for _, l := range ls {
		go serve(l, do)
	}
	return ls
}
