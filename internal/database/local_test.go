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
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"redactproxy/internal/netutil"
	"redactproxy/internal/testkit"
)

// echo is a server on this computer's loopback that greets and then says everything back.
func echo(t *testing.T, addr string) (port uint16, stop func()) {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go serve(l, func(c net.Conn) { fmt.Fprintln(c, "hello"); io.Copy(c, c) })
	return uint16(l.Addr().(*net.TCPAddr).Port), func() { l.Close() }
}

// said is what comes back on c for a line, and the greeting before it.
func said(c net.Conn, line string) string {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintln(c, line)
	c.(interface{ CloseWrite() error }).CloseWrite()
	b, _ := io.ReadAll(c)
	return string(b)
}

func TestRelayLeadsToThisComputersLoopback(t *testing.T) {
	port, _ := echo(t, "127.0.0.1:0")
	v6 := uint16(0)
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		l.Close()
		v6, _ = echo(t, "[::1]:0")
	}
	other, _ := echo(t, "127.0.0.1:0")
	dir := testkit.ShortDir(t)
	r, err := Relay(dir, func(p uint16) bool { return p != other })
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if fi, err := os.Stat(filepath.Join(dir, Socket)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the socket: %v, %v", fi.Mode(), err)
	}
	c := Computer{Socket: filepath.Join(dir, Socket), Net: (&net.Dialer{}).DialContext}
	for _, p := range []uint16{port, v6} {
		if p == 0 {
			continue
		}
		up, err := c.Dial(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		if got := said(up, "x"); got != "hello\nx\n" {
			t.Errorf("port %d: %q", p, got)
		}
	}
	if _, err := c.Dial(context.Background(), other); err == nil {
		t.Error("a port that the launcher wasn't told of")
	}
	free, stop := echo(t, "127.0.0.1:0")
	stop()
	if _, err := c.Dial(context.Background(), free); err == nil {
		t.Error("a port that nobody has")
	}

	// Without the launcher, or where its socket leads nowhere: Docker Desktop's name, and
	// that is asked for nowhere else.
	r.Close()
	var dialed []string
	c.Net = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, network+" "+strings.TrimPrefix(addr, dir))
		return nil, errors.New("no")
	}
	for name, want := range map[string]string{"": "unix /" + Socket, DockersName: "unix /" + Socket + ", tcp host.docker.internal:5432"} {
		c.Name, dialed = name, nil
		if _, err := c.Dial(context.Background(), 5432); err == nil || strings.Join(dialed, ", ") != want {
			t.Errorf("name %q: %v: %v, want %s", name, err, dialed, want)
		}
	}
}

// The state directory of a project deep in the file system has a longer path than a socket
// may have. In the proxy's container it is short.
func TestRelayInADeepDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("elsewhere Docker runs in a virtual machine, and the socket leads nowhere")
	}
	port, _ := echo(t, "127.0.0.1:0")
	dir := filepath.Join(t.TempDir(), strings.Repeat("x", 150))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := Relay(dir, func(uint16) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	short := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(dir, short); err != nil {
		t.Fatal(err)
	}
	up, err := Computer{Socket: filepath.Join(short, Socket), Net: (&net.Dialer{}).DialContext}.Dial(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	if got := said(up, "x"); got != "hello\nx\n" {
		t.Errorf("got %q", got)
	}
}

// The sandbox has the port while the database answers, and not otherwise.
func TestListenFollowsTheDatabase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	port, stop := echo(t, "127.0.0.1:0")
	stop()
	b := NewBook(Config{Open: []string{fmt.Sprintf("localhost:%d", port)}, Every: 20 * time.Millisecond, Dial: func(ctx context.Context, port uint16) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	}})
	go b.Watch(ctx)
	// The proxy, as the gateway answers for it.
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		to := netip.MustParseAddrPort(addr)
		if to.Addr() != Inside {
			t.Errorf("the helper dials %s", addr)
		}
		here, there := pipe(t)
		go func() {
			defer there.Close()
			if to.Port() == PortsPort {
				b.Follow(there)
			} else if up, err := b.Dial(ctx, to.Port()); err == nil {
				defer up.Close()
				netutil.Join(there, up)
			}
		}()
		return here, nil
	}
	// Its loopback is a second one of this computer: the database has the port on the first.
	in := testkit.SecondLoopback(t, port)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		Listen(ctx, dial, func(network, addr string) (net.Listener, error) { return net.Listen(network, in(addr)) })
	}()
	connect := func(host string) (net.Conn, error) {
		return net.Dial("tcp", in(net.JoinHostPort(host, fmt.Sprint(port))))
	}
	wait := func(what string, up bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			c, err := connect("127.0.0.1")
			if err == nil {
				c.Close()
			}
			if (err == nil) == up {
				return
			} else if time.Now().After(end) {
				t.Fatalf("%s: connecting to the sandbox's loopback: %v", what, err)
			}
		}
	}
	time.Sleep(100 * time.Millisecond)
	wait("the database is off", false)
	_, stop = echo(t, fmt.Sprintf("127.0.0.1:%d", port))
	wait("the database runs", true)
	for _, host := range []string{"127.0.0.1", "::1"} {
		if c, err := connect(host); err != nil || said(c, "select") != "hello\nselect\n" {
			t.Errorf("%s: %v", host, err)
		}
	}
	stop()
	if c, err := connect("127.0.0.1"); err == nil { // who comes now finds out
		said(c, "x")
	}
	wait("the database is off again", false)

	own, _ := echo(t, in(fmt.Sprintf("[::1]:%d", port))) // a program of the sandbox's own
	echo(t, fmt.Sprintf("127.0.0.1:%d", port))
	time.Sleep(300 * time.Millisecond)
	if c, err := connect("::1"); err != nil || said(c, "own") != "hello\nown\n" || !strings.HasSuffix(in(fmt.Sprintf("[::1]:%d", port)), fmt.Sprint(":", own)) {
		t.Errorf("the program that has the port: %v", err)
	}
	if c, err := connect("127.0.0.1"); err == nil {
		c.Close()
		t.Error("the user's database has the other half of a port that a program in the sandbox has")
	}
	cancel()
	wg.Wait()
}

// pipe is a connection with both of its ends.
func pipe(t *testing.T) (a, b net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if a, err = net.Dial("tcp", l.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if b, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// Docker takes the connection to a published port also where nobody in the container
// listens yet, and ends it at once.
func TestDatabaseThatOnlyDockerAnswersFor(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serve(l, func(net.Conn) {})
	b := NewBook(Config{Open: []string{"localhost:5432"}, Dial: func(ctx context.Context, port uint16) (net.Conn, error) {
		return net.Dial("tcp", l.Addr().String())
	}})
	if b.asks(context.Background(), 5432) {
		t.Error("it is there")
	}
	b.answers(5432, true)
	c, err := b.Dial(context.Background(), 5432)
	if err != nil {
		t.Fatal(err)
	}
	if bufio.NewReader(c).ReadByte(); len(b.List()) != 1 || b.List()[0].Up {
		t.Error("a connection that ended without a word left it up")
	}
}

// For MySQL's clients "localhost" is a socket and no port. One that a server of the sandbox's
// own has stays that one's.
func TestMySQLsSockets(t *testing.T) {
	defer func(were []string) { mysqlSockets = were }(mysqlSockets)
	for i, dir := 0, t.TempDir(); i < 3; i++ {
		mysqlSockets = append(mysqlSockets[:i:i], filepath.Join(dir, fmt.Sprint(i)))
	}
	on := func(network, addr string) (net.Listener, error) {
		if network == "tcp" {
			addr = "127.0.0.1:0"
		}
		return net.Listen(network, addr)
	}
	greets := func(line string) func(net.Conn) { return func(c net.Conn) { fmt.Fprint(c, line) } }
	own, err := net.Listen("unix", mysqlSockets[1])
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	// One is left of a helper that was killed.
	left, err := net.ListenUnix("unix", &net.UnixAddr{Name: mysqlSockets[0], Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	left.SetUnlinkOnClose(false)
	left.Close()
	os.WriteFile(mysqlSockets[2], []byte("a file"), 0o600)
	go serve(own, greets("own"))
	ls := listen(on, 3306, greets("the user's"))
	for i, want := range []string{"the user's", "own"} {
		c, err := net.Dial("unix", mysqlSockets[i])
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := io.ReadAll(c); string(got) != want {
			t.Errorf("%s: %q, want %q", mysqlSockets[i], got, want)
		}
		c.Close()
	}
	if b, _ := os.ReadFile(mysqlSockets[2]); string(b) != "a file" {
		t.Error("a file that is no socket is gone")
	}
	for _, l := range append(ls, listen(on, 5432, greets("PostgreSQL's"))...) {
		l.Close()
	}
	if _, err := net.Dial("unix", mysqlSockets[0]); err == nil {
		t.Error("the socket is there when the database is not, or for another one's port")
	}
}
