package egress

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/audit"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A marker put back is in the audit trail with its ID, type, host and
// field; the value, the path and the query are not.
func TestAuditSwaps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	aud, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, allowAll, func(c *Config) { c.Audit = aud })
	token := testkit.GitHub(51)
	tokMk, _ := w.store.Register(token, marker.Token, store.Origin{Source: store.SourceFile, Rule: "github-token"})
	pw := "Wombat-Battery-92"
	pwMk, _ := w.store.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Rule: "assignment"})
	up := w.serve(true, echoHandler)
	resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/secret-path?q="+pwMk),
		map[string]string{"Authorization": "token " + tokMk, "Content-Type": "application/json"}, `{"password":"`+pwMk+`"}`)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	aud.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	testkit.AssertNoLeak(t, s, "audit trail", token, pw)
	if strings.Contains(s, "secret-path") || strings.Contains(s, "q=") {
		t.Errorf("the trail holds the URL: %s", s)
	}
	tokID, pwID := marker.FindAll(tokMk)[0].ID, marker.FindAll(pwMk)[0].ID
	for _, want := range []string{
		`"event":"secret_swapped","face":"egress","host":"api.test","port":` + strconv.Itoa(int(up.port)) + `,"marker_id":"` + tokID + `","type":"token","position":"auth"`,
		`"marker_id":"` + pwID + `","type":"password","position":"url"`,
		`"marker_id":"` + pwID + `","type":"password","position":"body"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in\n%s", want, s)
		}
	}
}
