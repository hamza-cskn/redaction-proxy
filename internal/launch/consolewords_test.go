package launch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// proxyAt is a console for a proxy that answers with h; nil: nothing listens.
func proxyAt(t *testing.T, h http.HandlerFunc, run Runner) *Running {
	t.Helper()
	srv := httptest.NewServer(h)
	port := srv.Listener.Addr().(interface{ String() string }).String()
	r := &Running{Project: "rp-x", ConsoleToken: "t", dc: docker{run: run, project: "rp-x"}}
	for _, c := range port[strings.LastIndexByte(port, ':')+1:] {
		r.HostPort = r.HostPort*10 + int(c-'0')
	}
	if h == nil {
		srv.Close()
	} else {
		t.Cleanup(srv.Close)
	}
	return r
}

// The console doesn't wait forever for a proxy that is gone: it says why,
// and ends. One that is only silent, or a Docker that is, it says once and
// goes on waiting.
func TestConsoleWithoutProxy(t *testing.T) {
	defer func(d time.Duration) { again = d }(again)
	again = time.Millisecond
	refuses := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	for name, c := range map[string]struct {
		h         http.HandlerFunc
		ps, log   string
		err       error
		ends, say string
	}{
		"stopped elsewhere":      {ends: "the sandbox was stopped, by Docker or from another window"},
		"another one's port now": {h: refuses, ends: "the sandbox was stopped, by Docker or from another window"},
		"the proxy ended": {log: `proxy-1  | {"level":"ERROR","msg":"redactproxy failed","err":"store: no space left on device"}` + "\n",
			ends: "the proxy stopped, and the sandbox with it: store: no space left on device"},
		"no Docker": {err: errors.New("exit status 1"), say: "Docker doesn't answer, so the sandbox can't work: start Docker again. This window waits for it.\n"},
		"busy":      {ps: "0123456789ab\n", say: "The proxy doesn't answer at the moment. This window tries on.\n"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			asked := 0
			r := proxyAt(t, c.h, func(_ context.Context, _ io.Reader, _ []string, _ string, args ...string) ([]byte, error) {
				if slices.Contains(args, "logs") {
					return []byte(c.log), nil
				}
				if asked++; asked == 5 {
					cancel()
				}
				return []byte(c.ps), c.err
			})
			var out strings.Builder
			err := r.Watch(ctx, &out, nil)
			if c.ends == "" && err != nil || c.ends != "" && (err == nil || err.Error() != c.ends) {
				t.Errorf("ended with %v, want %q", err, c.ends)
			}
			if out.String() != c.say {
				t.Errorf("said %q, want %q", out.String(), c.say)
			}
		})
	}
}

// A word the console doesn't know is named, with those it does.
func TestConsoleWords(t *testing.T) {
	r := proxyAt(t, nil, nil)
	for typed, want := range map[string]string{
		"":            "",
		"   ":         "",
		"help":        Commands,
		"?":           Commands,
		"lst":         `"lst" is no command here. ` + Commands,
		"yes we can":  `"yes" is no command here. ` + Commands,
		"show":        `"show" is typed another way. ` + Commands,
		"approve":     "Nothing was decided. The proxy doesn't answer.",
		"approve 1":   "Nothing was decided. The proxy doesn't answer.",
		"list":        "The proxy doesn't answer.",
		"\x1b[31mred": `"?[31mred" is no command here. ` + Commands,
	} {
		if got := r.Command(typed); got != want {
			t.Errorf("%q: %q, want %q", typed, got, want)
		}
	}
}
