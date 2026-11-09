package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32)+"\n")
	api := write(t, dir, "api.key", "real-api-key\n")
	declared := write(t, dir, "declared.json", `["codename-orion", "ab"]`)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	cfg, at, err := parse(log, []string{"-store-key-file", key, "-api-key-file", api, "-declared-file", declared,
		"-container-id", "c1", "-dns-listen", "127.0.0.1:5353", "-declared-domains", "corp.example, ,lab.example"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIKey != "real-api-key" || len(cfg.StoreKey) != 32 || cfg.ContainerID != "c1" || cfg.Upstream.Host != "api.anthropic.com" {
		t.Fatalf("config wrong: %+v", cfg)
	}
	if len(cfg.Declared) != 2 || len(cfg.DeclaredDomains) != 2 || at.dns != "127.0.0.1:5353" || at.llm != "127.0.0.1:8080" {
		t.Fatalf("lists wrong: %q %q %+v", cfg.Declared, cfg.DeclaredDomains, at)
	}
	if strings.Contains(logs.String(), "codename") || strings.Contains(logs.String(), "real-api-key") {
		t.Fatalf("a secret was logged: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "short declared secret") {
		t.Fatal("short declared entry not warned about")
	}
}

func TestParseRejects(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, args := range map[string][]string{
		"no store key":         {},
		"empty store key":      {"-store-key-file", write(t, dir, "empty", "\n")},
		"short store key":      {"-store-key-file", write(t, dir, "short", "abcd")},
		"non-hex store key":    {"-store-key-file", write(t, dir, "nonhex", strings.Repeat("zz", 32))},
		"missing api key":      {"-store-key-file", key, "-api-key-file", filepath.Join(dir, "absent")},
		"bad declared file":    {"-store-key-file", key, "-declared-file", write(t, dir, "bad.json", `{"a":"secret-entry"}`)},
		"bad upstream":         {"-store-key-file", key, "-upstream", "not a url"},
		"unknown flag":         {"-store-key-file", key, "-nope"},
		"declared single char": {"-store-key-file", key, "-declared-file", write(t, dir, "one.json", `["x"]`)},
	} {
		if _, _, err := parse(quiet, args); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret-entry") {
			t.Errorf("%s: error echoes a declared entry: %v", name, err)
		}
	}
}

func TestParseGateway(t *testing.T) {
	dir := t.TempDir()
	key := write(t, dir, "store.key", strings.Repeat("ab", 32))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	pol := write(t, dir, "policy.json", `{"mode":"paranoid","allow":["github.com","db.internal:5432"]}`)
	cfg, at, err := parse(quiet, []string{"-store-key-file", key, "-gateway-listen", "127.0.0.1:15001", "-policy-file", pol})
	if err != nil {
		t.Fatal(err)
	}
	if at.gateway != "127.0.0.1:15001" || cfg.Policy == nil || cfg.Policy.Mode != "paranoid" || !cfg.Policy.Allowed("db.internal", 5432) {
		t.Fatalf("gateway config wrong: %+v %+v", at, cfg.Policy)
	}
	if cfg.OrigDst == nil || cfg.Resolve == nil || cfg.Dial == nil || cfg.CAPath == "" {
		t.Fatal("gateway functions or CA path not set")
	}
	for name, file := range map[string]string{
		"missing policy": "",
		"unknown field":  write(t, dir, "unknown.json", `{"allow":["a.com"],"alow":["b.com"]}`),
		"bad entry":      write(t, dir, "bad.json", `{"allow":["*"]}`),
		"not json":       write(t, dir, "notjson.json", `allow: a.com`),
		"absent file":    filepath.Join(dir, "absent.json"),
	} {
		args := []string{"-store-key-file", key, "-gateway-listen", "127.0.0.1:15001"}
		if file != "" {
			args = append(args, "-policy-file", file)
		}
		if _, _, err := parse(quiet, args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
