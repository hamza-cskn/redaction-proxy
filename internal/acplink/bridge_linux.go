package acplink

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Bridge is the link's end in the sandbox: it listens, and for each link
// with the password it starts the agent with the link as its standard
// input and output. A process of its own does that (the command one, then
// the agent's: ServeOne), so that it can end the agent with everything the
// agent started, and nothing of another link.
func Bridge(listen, password string, one, agent []string) error {
	env := os.Environ()
	for i, kv := range env {
		if strings.HasPrefix(kv, PasswordEnv+"=") {
			env = append(env[:i:i], env[i+1:]...)
			break
		}
	}
	srv := &http.Server{Addr: listen, ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status, reason := asks(r, password); status != 0 {
			http.Error(w, "redaction proxy: "+reason, status)
			return
		}
		conn, err := take(w)
		if err != nil {
			return
		}
		defer conn.Close()
		f, err := conn.(*net.TCPConn).File()
		if err != nil {
			return
		}
		defer f.Close()
		cmd := exec.Command(one[0], append(one[1:], agent...)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = f, f, os.Stderr, env
		// It ends with the bridge, and takes its agent with it.
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		cmd.Run()
	})}
	return srv.ListenAndServe()
}

const (
	// grace is how long the agent has to end by itself once the link has:
	// it saves what it has of the session.
	grace = 2 * time.Second
	// maxStderr bounds what one agent's standard error adds to the
	// container's log.
	maxStderr = 1 << 20
)

// ServeOne serves one link, which is its standard input and output: it
// runs the agent until the link or the agent ends, and then kills
// everything the agent started. A process group would not hold them: a
// command the agent runs in a session of its own (setsid) has left it. So
// this process is the one orphans of its descendants are given to (a
// "child subreaper"): whatever the agent started stays below it, and is
// found there.
func ServeOne(agent []string) error {
	const setChildSubreaper = 36 // PR_SET_CHILD_SUBREAPER
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, setChildSubreaper, 1, 0); errno != 0 {
		return errno
	}
	cmd := exec.Command(agent[0], agent[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errs, errW, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		return err
	}
	exited, copied, left := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	go func() { io.Copy(os.Stdout, out); close(copied) }()
	go func() {
		if n, _ := io.Copy(os.Stderr, io.LimitReader(errs, maxStderr)); n == maxStderr {
			io.WriteString(os.Stderr, "\nredaction proxy: no more of this agent's standard error is logged\n")
			io.Copy(io.Discard, errs)
		}
	}()
	go func() { io.Copy(stdin, os.Stdin); stdin.Close(); close(left) }()
	select {
	case <-exited:
	case <-left:
		select {
		case <-exited:
		case <-time.After(grace):
		}
	}
	killBelow()
	<-exited
	// Whoever held the agent's output is dead: what it wrote is all there.
	select {
	case <-copied:
	case <-time.After(grace):
	}
	return nil
}

// killBelow kills every process below this one, until none is left: one
// that was just started is found the next time round.
func killBelow() {
	for range 500 {
		below := descendants()
		if len(below) == 0 {
			return
		}
		for _, pid := range below {
			syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// descendants returns the processes below this one that still run (a dead
// one that nobody has waited for yet is left out), from /proc.
func descendants() []int {
	parent := map[int]int{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		// pid (name) state ppid ...: the name may hold anything, so the
		// fields are counted from its closing bracket.
		stat, _ := os.ReadFile("/proc/" + e.Name() + "/stat")
		f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(f) < 2 || f[0] == "Z" {
			continue
		}
		parent[pid], _ = strconv.Atoi(f[1])
	}
	self := os.Getpid()
	var below []int
	for pid := range parent {
		for p, depth := parent[pid], 0; p > 1 && depth < len(parent); p, depth = parent[p], depth+1 {
			if p == self {
				below = append(below, pid)
				break
			}
		}
	}
	return below
}
