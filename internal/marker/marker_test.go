package marker

import (
	"bytes"
	"strings"
	"testing"
)

func testMinter(t *testing.T) *Minter {
	t.Helper()
	m, err := NewMinter(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestIDDeterministicAndKeyed(t *testing.T) {
	m := testMinter(t)
	a, b := m.ID("hunter2"), m.ID("hunter2")
	if a != b {
		t.Fatalf("same value gave different IDs: %s %s", a, b)
	}
	if len(a) != IDLen {
		t.Fatalf("ID length %d, want %d", len(a), IDLen)
	}
	if m.ID("hunter3") == a {
		t.Fatal("different values gave the same ID")
	}
	other, _ := NewMinter(bytes.Repeat([]byte{8}, 32))
	if other.ID("hunter2") == a {
		t.Fatal("different keys gave the same ID")
	}
}

func TestShortKeyRejected(t *testing.T) {
	if _, err := NewMinter(make([]byte, 16)); err == nil {
		t.Fatal("expected an error for a 16-byte key")
	}
}

func TestFindAllGluedToText(t *testing.T) {
	m := testMinter(t)
	mk := Format(Password, m.ID("x"))
	s := "DB_PASSWORD=" + mk + "&next=" + Format(IP, m.ID("10.0.0.1")) + "tail"
	got := FindAll(s)
	if len(got) != 2 {
		t.Fatalf("found %d markers, want 2", len(got))
	}
	if got[0].Type != Password || got[0].ID != m.ID("x") || s[got[0].Start:got[0].End] != mk {
		t.Fatalf("bad first match: %+v", got[0])
	}
	if got[1].Type != IP {
		t.Fatalf("bad second type: %s", got[1].Type)
	}
}

func TestPatternRejectsMalformed(t *testing.T) {
	bad := []string{
		"__redacted_ip_123__",                             // short ID
		"__redacted_IP_" + strings.Repeat("a", 32) + "__", // uppercase type
		"__redacted_ip_" + strings.Repeat("g", 32) + "__", // not hex
	}
	for _, s := range bad {
		if Pattern.MatchString(s) {
			t.Errorf("pattern matched malformed marker %q", s)
		}
	}
}

func TestTypeValidity(t *testing.T) {
	for _, ty := range []Type{Password, PasswordHash, NationalID, Declared} {
		if !ty.Valid() {
			t.Errorf("%s should be valid", ty)
		}
	}
	for _, ty := range []Type{"", "ip_loopback", "API"} {
		if ty.Valid() {
			t.Errorf("%q should be invalid", ty)
		}
	}
	if !Email.Personal() || Password.Personal() {
		t.Fatal("Personal() wrong")
	}
}
