package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"redactproxy/internal/audit"
	"redactproxy/internal/launch"
)

// auditCmd prints the last events of the audit trail of the project in
// this directory, one line each, or checks the trail's chain (-verify).
func auditCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	n := fs.Int("n", 50, "how many of the last events to print; 0 prints all")
	verify := fs.Bool("verify", false, "check that no line was changed, taken out or moved")
	state := fs.String("state-dir", "", "the project's state directory (default ~/.redactproxy/<project>)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	dir := *state
	if dir == "" {
		ws, err := os.Getwd()
		if err != nil {
			return err
		}
		if dir, err = launch.StateDir(ws); err != nil {
			return err
		}
	}
	f, err := os.Open(filepath.Join(dir, "audit.ndjson"))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no audit trail in %s yet: the proxy writes it from the next launch on", dir)
	} else if err != nil {
		return err
	}
	defer f.Close()
	if *verify {
		count, err := audit.Verify(f)
		if err != nil {
			return fmt.Errorf("the audit trail is broken at %w", err)
		}
		fmt.Fprintf(out, "OK: %d events, each line holds the hash of the one before\n", count)
		return nil
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if *n > 0 && len(lines) > *n {
			lines = lines[1:]
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, l := range lines {
		var e audit.Event
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			fmt.Fprintln(out, "(not an event; redactproxy audit -verify)")
			continue
		}
		fmt.Fprintln(out, auditLine(e))
	}
	return nil
}

// auditLine is e in one line: its time, number and what it was, then the
// fields it has.
func auditLine(e audit.Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s #%d %s", e.Time.Local().Format("2006-01-02 15:04:05"), e.Seq, e.Event)
	host, port := e.Host, ""
	if e.Port != 0 && host != "" {
		host += ":" + strconv.Itoa(int(e.Port))
	} else if e.Port != 0 {
		port = strconv.Itoa(int(e.Port))
	}
	marker := ""
	if e.MarkerID != "" {
		marker = e.Type + "/" + e.MarkerID
	}
	for _, kv := range [][2]string{{"face", e.Face}, {"host", host}, {"port", port}, {"entry", e.Entry}, {"marker", marker},
		{"position", e.Position}, {"by", e.By}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, " %s=%s", kv[0], kv[1])
		}
	}
	if e.Reason != "" {
		fmt.Fprintf(&b, " reason=%q", e.Reason)
	}
	return b.String()
}
