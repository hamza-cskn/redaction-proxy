package jsontree

import (
	"testing"
)

func TestRoundTripKeepsOrderAndNumbers(t *testing.T) {
	in := `{"z":1,"a":{"y":[1.50,2e10,12345678901234567890],"b":null},"m":"x\"\n é","t":true}`
	v, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	want := in // a round trip must reproduce the input exactly
	if string(out) != want {
		t.Fatalf("round trip:\n got %s\nwant %s", out, want)
	}
}

func TestRejectsInvalid(t *testing.T) {
	for _, s := range []string{`{"a":1`, `{"a":1}{}`, `[1,]`, `{1:2}`, ``} {
		if _, err := Parse([]byte(s)); err != ErrSyntax {
			t.Errorf("Parse(%q) error = %v, want ErrSyntax", s, err)
		}
	}
}

func TestDepthLimit(t *testing.T) {
	deep := make([]byte, 0, 2*(maxDepth+2))
	for i := 0; i < maxDepth+2; i++ {
		deep = append(deep, '[')
	}
	for i := 0; i < maxDepth+2; i++ {
		deep = append(deep, ']')
	}
	if _, err := Parse(deep); err == nil {
		t.Fatal("expected the depth limit to reject deeply nested input")
	}
}

func TestWithDoesNotModify(t *testing.T) {
	o := Object{{"a", "1"}}
	o2 := o.With("a", "2").With("b", "3")
	if o.String("a") != "1" || o2.String("a") != "2" || o2.String("b") != "3" {
		t.Fatalf("With modified the original or failed: %v %v", o, o2)
	}
}
