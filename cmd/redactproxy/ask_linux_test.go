package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pty is a terminal: what is written to the user's side is typed, what is
// read from it is on the screen.
func pty(t *testing.T) (user, program *os.File) {
	t.Helper()
	user, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	n, err := unix.IoctlGetInt(int(user.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(user.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err != nil {
		t.Skip(err)
	}
	program, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { user.Close(); program.Close() })
	return user, program
}

// A key that is typed doesn't show on the screen, and Ctrl-C at the question
// leaves a terminal that shows what is typed again.
func TestSecretIsNotShown(t *testing.T) {
	user, program := pty(t)
	old := os.Stdin
	os.Stdin = program
	defer func() { os.Stdin = old }()
	shows := func() bool {
		s, err := unix.IoctlGetTermios(int(program.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		return s.Lflag&unix.ECHO != 0
	}
	hides := func() {
		for i := 0; shows() && i < 200; i++ {
			time.Sleep(5 * time.Millisecond)
		}
	}
	go func() {
		hides()
		io.WriteString(user, "typed in the dark\n")
	}()
	got, err := secret(context.Background(), program, "Key: ")
	if err != nil || got != "typed in the dark" || !shows() {
		t.Errorf("%q, %v, the terminal shows %v", got, err, shows())
	}
	io.WriteString(program, "end")
	screen := ""
	for b := make([]byte, 256); !strings.HasSuffix(screen, "end"); {
		n, err := user.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		screen += string(b[:n])
	}
	if strings.Contains(screen, "dark") || !strings.HasPrefix(screen, "Key: ") {
		t.Errorf("on the screen: %q", screen)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { hides(); cancel() }()
	if _, err := secret(ctx, program, "Key: "); err == nil || !shows() {
		t.Errorf("stopped: %v, the terminal shows %v", err, shows())
	}
	io.WriteString(user, "\n") // ends the reader that is left
}
