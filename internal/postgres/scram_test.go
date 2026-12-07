package postgres

import (
	"strings"
	"testing"
)

// The exchange of RFC 7677 §3: user "user", password "pencil".
func TestScramRFC7677(t *testing.T) {
	s := &scram{user: "user", nonce: "rOprNGfwEbeRWgbNEkqO"}
	if got := s.first(); got != "n,,n=user,r=rOprNGfwEbeRWgbNEkqO" {
		t.Fatalf("client-first: %q", got)
	}
	final, err := s.final("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "pencil", false)
	if err != nil {
		t.Fatal(err)
	}
	if want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="; final != want {
		t.Fatalf("client-final: %q", final)
	}
	if err := s.verify("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="); err != nil {
		t.Fatal(err)
	}
	if err := s.verify("v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="); err != errScramSignature {
		t.Fatalf("a wrong signature: %v", err)
	}
	if err := s.verify("e=invalid-proof"); err != errScramSignature {
		t.Fatalf("an error in place of the signature: %v", err)
	}
}

// What a server may not say in its first message.
func TestScramServerFirstRefused(t *testing.T) {
	for _, c := range []struct {
		first string
		weak  bool
		want  error
	}{
		{"r=abcXYZ,s=c2FsdA==,i=4096", false, nil},
		{"r=abcXYZ,s=c2FsdA==,i=4096,x=later-extension", false, nil},
		{"r=XYZ,s=c2FsdA==,i=4096", false, errScramNonce},    // not ours
		{"r=abc,s=c2FsdA==,i=4096", false, errScramNonce},    // ours and no more
		{"r=abXYZc,s=c2FsdA==,i=4096", false, errScramNonce}, // ours, not at the start
		{"r=abcXYZ,s=c2FsdA==,i=4095", false, errScramWeak},
		{"r=abcXYZ,s=c2FsdA==,i=4095", true, nil},
		{"r=abcXYZ,s=c2FsdA==,i=1", false, errScramWeak},
		{"r=abcXYZ,s=c2FsdA==,i=0", true, errScramIterations},
		{"r=abcXYZ,s=c2FsdA==,i=-5", true, errScramIterations},
		{"r=abcXYZ,s=c2FsdA==,i=2000001", true, errScramIterations},
		{"r=abcXYZ,s=c2FsdA==,i=99999999999999999999", true, errScramMessage},
		{"r=abcXYZ,s=c2FsdA==,i=", false, errScramMessage},
		{"r=abcXYZ,s=!!,i=4096", false, errScramMessage},
		{"r=abcXYZ,s=,i=4096", false, errScramMessage},
		{"s=c2FsdA==,r=abcXYZ,i=4096", false, errScramMessage},
		{"m=ext,r=abcXYZ,s=c2FsdA==,i=4096", false, errScramMessage},
		{"e=other-error", false, errScramMessage},
		{"", false, errScramMessage},
	} {
		s := &scram{nonce: "abc"}
		final, err := s.final(c.first, "pw", c.weak)
		if err != c.want {
			t.Errorf("%q weak=%v: %v, want %v", c.first, c.weak, err, c.want)
		}
		if err != nil && (final != "" || s.server != nil) {
			t.Errorf("%q: a proof was made for a refused message", c.first)
		}
		if err == nil && !strings.HasPrefix(final, "c=biws,r=abcXYZ,p=") {
			t.Errorf("%q: client-final %q", c.first, final)
		}
	}
	// Without a proof made there is no signature to accept.
	if err := (&scram{nonce: "abc"}).verify("v="); err != errScramSignature {
		t.Fatalf("a signature before the proof: %v", err)
	}
}

func TestScramNonceFresh(t *testing.T) {
	a, _ := newScram()
	b, _ := newScram()
	if a.nonce == b.nonce || len(a.nonce) < 24 || strings.ContainsAny(a.nonce, ",") {
		t.Fatalf("nonces %q %q", a.nonce, b.nonce)
	}
}
