package fsproj

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/testkit"
)

// Files as they are in public repositories, shortened to what is around the
// text that is hidden, which is made up. An edit next to it arrives, what
// hides it can't be deleted, and a restart shows nothing.
func TestCutInRealFiles(t *testing.T) {
	photo := "/9j/4AAQSkZJRgABAgAAAQABAAD/" + testkit.Entropy(17000, 71)
	var mail strings.Builder
	for rest := photo; rest != ""; rest = rest[min(60, len(rest)):] {
		mail.WriteString(rest[:min(60, len(rest))] + "\n")
	}
	report := base64.StdEncoding.EncodeToString([]byte("{\n  \"schemaVersion\": 1,\n  \"env\": \"GITHUB_TOKEN=" + testkit.GitHub(72) + "\",\n" +
		strings.Repeat("  \"scenario\": {\"spec\": \"Async webhook + 1 noop, 1KB payload\", \"nodes\": 1},\n", 110) + "  \"durationMs\": 68829\n}"))
	for name, tc := range map[string]struct {
		real, hidden string
		edit         func(string) string
	}{
		// jpadilla/pyjwt, tests/test_algorithms.py. No end follows the key's
		// header: the code below it may be hidden or not, an edit arrives.
		"a key's header in a Python test": {
			real: "    def test_hmac_should_accept_incomplete_pem_marker(self) -> None:\n" +
				"        algo = HMACAlgorithm(HMACAlgorithm.SHA256)\n" +
				"        key = b\"" + testkit.PEM("BEGIN PUBLIC KEY") + "\" * 10000\n\n" +
				"        assert algo.prepare_key(key) == key\n" +
				strings.Repeat("\n    def test_hmac_should_reject_a_later_pem_block(self) -> None:\n"+
					"        with pytest.raises(InvalidKeyError):\n            algo.prepare_key(key)\n", 70),
			edit: func(s string) string {
				return strings.Replace(s, "incomplete_pem_marker", "a_header", 1) + "\n    def test_last(self) -> None:\n        pass\n"
			},
		},
		// chatwoot/chatwoot, spec/fixtures/files/only_attachments.eml
		"a photo in a mail": {
			real: "----==_mimepart_6215d536dff18_10bc61914021741\nContent-Type: image/jpeg;\n filename=66638193_o.jpg\n" +
				"Content-Transfer-Encoding: base64\nContent-Disposition: attachment;\n filename=66638193_o.jpg\n\n" +
				mail.String() + "\n----==_mimepart_6215d536dff18_10bc61914021741--\n",
			hidden: photo[:60],
			edit: func(s string) string {
				return strings.ReplaceAll(s, "66638193_o.jpg", "photo.jpg") + "\n"
			},
		},
		// n8n-io/n8n, packages/quality/testing/playwright/scripts/__fixtures__,
		// a test-results.json: all in one line, with no newline at its end.
		"a report in a line of JSON": {
			real: `{"config":{"version":"1.60.0"},"suites":[{"title":"webhook-single-instance.spec.ts","line":17,"column":6,"tests":[{"results":[{"status":"passed",` +
				`"attachments":[{"name":"run-report.json","contentType":"application/json","body":"` + report + `"},{"name":"more.json","body":""}]}]}]}]}`,
			hidden: report[:200],
			edit: func(s string) string {
				return strings.Replace(strings.Replace(s, `"line":17`, `"line":18`, 1), "more.json", "summary.json", 1)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"f": tc.real})
			r.p.quiet = 0
			shown := func(when string) string {
				s := r.readProj("f")
				testkit.AssertNoLeak(t, s, "the projection "+when, tc.hidden)
				if tc.hidden != "" && !strings.Contains(s, detect.CutText) {
					t.Fatalf("%s no cut: %.300q", when, s)
				}
				return s
			}
			r.sandboxWrite("f", tc.edit(shown("at first")))
			want := tc.edit(tc.real)
			if got := r.readReal("f"); got != want || got == tc.real {
				t.Fatalf("after an edit the real file has %d bytes, want %d: %.300q", len(got), len(want), got)
			}
			s := shown("after an edit")
			if i := strings.Index(s, detect.CutText); i >= 0 {
				end := len(s)
				if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
					end = i + j + 1
				}
				for what, c := range map[string]string{"its line deleted": s[:strings.LastIndexByte(s[:i], '\n')+1] + s[end:], "written anew": "{}\n"} {
					r.sandboxWrite("f", c)
					r.sync()
					if got := r.readReal("f"); got != want {
						t.Errorf("%s: the real file has %d bytes, want %d", what, len(got), len(want))
					}
				}
			}
			r.relaunch(nil)
			shown("after a restart")
			if got := r.readReal("f"); got != want {
				t.Errorf("after a restart the real file has %d bytes, want %d", len(got), len(want))
			}
		})
	}
}
