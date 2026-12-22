package fsproj

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// A text that had something hidden can still hold it when it is no text any
// more. Nobody reads it there, so the sandbox doesn't get it, and the user is
// told. A password that is a plain word is known nowhere but in its place.
func TestTextThatIsNoneAnyMore(t *testing.T) {
	word := testkit.Word(8801)
	r := newRig(t, false, map[string]string{"mail.yml": "password: " + word + "\n", "cache.bin": "", "logo.png": "see logo.svg\n"})
	in16 := func(s string) string {
		b := []byte{0xff, 0xfe}
		for _, u := range utf16.Encode([]rune(s)) {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		return string(b)
	}
	const cache, png = "\x01\x00\x00\x00\xfe\xff\x00rows", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	r.writeReal("mail.yml", in16("password: "+word+"\n"))
	r.writeReal("cache.bin", cache)
	r.writeReal("logo.png", png)
	for range 2 {
		r.sync()
		if b, err := os.ReadFile(filepath.Join(r.proj, "mail.yml")); err == nil {
			t.Errorf("the sandbox has %q", b)
		}
	}
	if ev := r.events(alarm.Notice); r.p.Withheld["mail.yml"] == "" || len(ev) != 1 || ev[0].Path != "mail.yml" {
		t.Errorf("withheld: %v; the user reads %v", r.p.Withheld, ev)
	}
	// Nothing was hidden in these.
	if r.readProj("cache.bin") != cache || r.readProj("logo.png") != png {
		t.Errorf("cache.bin: %q, logo.png: %q", r.readProj("cache.bin"), r.readProj("logo.png"))
	}
}
