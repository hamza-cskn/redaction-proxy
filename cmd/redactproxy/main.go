// Command redactproxy runs the redaction proxy's LLM endpoint (design §3.2).
// Claude Code reaches it through ANTHROPIC_BASE_URL.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"redactproxy/internal/detect"
	"redactproxy/internal/llm"
	"redactproxy/internal/marker"
	"redactproxy/internal/netutil"
	"redactproxy/internal/store"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("redactproxy failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	var (
		listen       = flag.String("listen", "127.0.0.1:8080", "address of the LLM endpoint (the target of ANTHROPIC_BASE_URL)")
		upstream     = flag.String("upstream", "https://api.anthropic.com", "Anthropic API base URL")
		apiKeyFile   = flag.String("api-key-file", "", "file holding the real Anthropic API key; empty forwards the client's own credentials (testing only)")
		storePath    = flag.String("store", "/var/lib/redactproxy/store.bin", "marker store file")
		storeKeyFile = flag.String("store-key-file", "", "file holding the store key as 64 hex characters (from the host keychain, via the launcher)")
		containerID  = flag.String("container-id", "", "launcher-assigned ID of the agent container")
		declaredFile = flag.String("declared-file", "", "optional JSON array of declared secrets (exact strings)")
		domains      = flag.String("declared-domains", "", "comma-separated domains whose names are secrets")
		mark         = flag.Int("mark", 0, "packet mark (SO_MARK) for the proxy's own connections; Linux only")
		dumpLimit    = flag.Int("dump-limit", 50, "personal-data values per tool result before it is withheld")
	)
	flag.Parse()

	var apiKey string
	if *apiKeyFile != "" {
		k, err := readSecret(*apiKeyFile, "api-key-file")
		if err != nil {
			return err
		}
		apiKey = k
	} else {
		log.Warn("no -api-key-file: forwarding the client's own credentials (testing only)")
	}
	keyHex, err := readSecret(*storeKeyFile, "store-key-file")
	if err != nil {
		return err
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return errors.New("-store-key-file must hold 64 hex characters")
	}
	st, err := store.Open(*storePath, key, *containerID)
	if err != nil {
		return err
	}
	if *declaredFile != "" {
		n, err := registerDeclared(log, st, *declaredFile)
		if err != nil {
			return err
		}
		log.Info("declared secrets loaded", "count", n)
	}
	up, err := url.Parse(*upstream)
	if err != nil || up.Scheme == "" || up.Host == "" {
		return errors.New("invalid -upstream URL")
	}
	dialer, err := netutil.Dialer(*mark)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 10 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
	}}
	h := llm.New(llm.Config{Upstream: up, APIKey: apiKey, Client: client, Log: log, DumpLimit: *dumpLimit},
		detect.New(st, detect.Config{DeclaredDomains: splitList(*domains)}), st)
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("llm endpoint listening", "addr", *listen, "upstream", up.Host, "container", *containerID)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
	return st.Flush()
}

// readSecret reads a one-line secret file. The value is never logged.
func readSecret(path, flagName string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("-%s is required", flagName)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("-%s: %w", flagName, err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("-%s is empty", flagName)
	}
	return s, nil
}

// registerDeclared registers the user's declared secrets (D-64) from a JSON
// array of strings, the legacy proxy's user_defined_secrets.json format.
// Entries are never logged, only the index and length of short ones.
func registerDeclared(log *slog.Logger, st *store.Store, path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("-declared-file: %w", err)
	}
	var values []string
	if err := json.Unmarshal(b, &values); err != nil {
		return 0, errors.New("-declared-file must hold a JSON array of strings")
	}
	values, short, err := detect.ValidateDeclared(values)
	if err != nil {
		return 0, err
	}
	for _, i := range short {
		log.Warn("short declared secret matches widely", "entry", i)
	}
	for _, v := range values {
		if _, err := st.Register(v, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
			return 0, err
		}
	}
	return len(values), st.Flush()
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
