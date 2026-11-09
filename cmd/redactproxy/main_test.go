package main

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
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
	if cfg.OrigDst == nil || cfg.Resolve == nil || cfg.Dial == nil || cfg.CAPath == "" || cfg.Unpack == nil {
		t.Fatal("gateway functions, CA path or unpack process not set")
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

// Between sessions, the user lists and decides queued de-redactions (§8).
func TestApprovalsCommand(t *testing.T) {
	dir := t.TempDir()
	keyHex := strings.Repeat("cd", 32)
	keyFile := write(t, dir, "store.key", keyHex)
	storePath := filepath.Join(dir, "store.bin")
	key, _ := hex.DecodeString(keyHex)
	st, err := store.Open(storePath, key, "c1")
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := st.Register("S3cretPassw0rd!", marker.Password, store.Origin{Source: store.SourceFile, Rule: "assignment"})
	id := marker.FindAll(mk)[0].ID
	st.Queue(store.Approval{ID: id, Host: "db.internal", Position: "auth", Reason: "not bound"})
	st.Queue(store.Approval{ID: id, Host: "db.internal", Position: "body", Reason: "not bound"})
	st.Flush()

	common := []string{"-store", storePath, "-store-key-file", keyFile, "-container-id", "c1"}
	var out bytes.Buffer
	if err := approvalsCmd(append(common, "list"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "db.internal") || !strings.Contains(out.String(), id) ||
		!strings.Contains(out.String(), "password") || strings.Contains(out.String(), "S3cretPassw0rd!") {
		t.Fatalf("list output:\n%s", out.String())
	}
	out.Reset()
	if err := approvalsCmd(append(common, "approve", "0"), &out); err != nil || out.String() != "approved request 0\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	out.Reset()
	if err := approvalsCmd(append(common, "deny", "0"), &out); err != nil || out.String() != "denied request 0\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	for _, bad := range [][]string{{"approve", "5"}, {"approve", "x"}, {"frobnicate"}, {}} {
		if err := approvalsCmd(append(common, bad...), io.Discard); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	st2, _ := store.Open(storePath, key, "c1")
	if !st2.Approved(id, "db.internal", "auth") || st2.Approved(id, "db.internal", "body") || len(st2.Pending()) != 0 {
		t.Fatal("decisions not saved")
	}
}

// The binary is its own unpack child: decoded content comes out in frames
// ending with the end frame.
func TestUnpackCommand(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("decoded content"))
	zw.Close()
	var out bytes.Buffer
	if err := unpackCmd([]string{"gzip"}, &gz, &out); err != nil {
		t.Fatal(err)
	}
	b := out.Bytes()
	if !bytes.Contains(b, []byte("decoded content")) || !bytes.HasSuffix(b, []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0}) {
		t.Fatalf("output %x", b)
	}
	for _, bad := range [][]string{{}, {"tar"}, {"gzip", "extra"}} {
		if err := unpackCmd(bad, bytes.NewReader(nil), io.Discard); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := unpackCmd([]string{"zip"}, strings.NewReader("not a zip"), io.Discard); err == nil {
		t.Error("garbage accepted")
	}
}
