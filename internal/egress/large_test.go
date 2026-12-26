package egress

import (
	"net/http"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A value over 8 KiB is no entry of the store, and is a known value like any
// other: a request with it in clear is refused, whole or in part, and so is a
// push. What was cut only because it was too much to judge goes out.
func TestLargeValueInClearRefused(t *testing.T) {
	v := testkit.Entropy(9000, 2101)
	var lines []string
	for rest := testkit.Entropy(12000, 2102); rest != ""; rest = rest[min(64, len(rest)):] {
		lines = append(lines, rest[:min(64, len(rest))])
	}
	key, image := strings.Join(lines, "\n"), strings.Repeat(testkitB64(testkit.Entropy(5700, 2103))+"\n", 3)
	for _, strict := range []bool{false, true} {
		w, bus := newWorld(t, allowAll, nil), (*alarm.Bus)(nil)
		if strict {
			w, bus = strictWorld(t, gateway.PolicyConfig{Allow: []string{"*.test:*"}})
		}
		for _, s := range []string{v, key} {
			if _, err := w.engine.RedactAs(s, marker.Token, "test", store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
				t.Fatal(err)
			}
		}
		if res, err := w.engine.Redact("img: |\n"+image, detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "a.yaml"}); err != nil || !strings.Contains(res.Text, detect.CutText) {
			t.Fatalf("the image isn't cut: %v", err)
		}
		up := w.serve(true, jsonHandler(`{}`))
		post := func(body string) int {
			t.Helper()
			resp, answer, err := w.do("POST", endpoint("https", "api.test", up, "/"), map[string]string{"Content-Type": "text/plain"}, body)
			if err != nil {
				t.Fatal(err)
			}
			testkit.AssertNoLeak(t, answer, "the answer", v, key)
			return resp.StatusCode
		}
		for name, body := range map[string]string{"whole": "a=" + v, "a part": "it begins with " + v[:60], "lines": "> " + strings.Join(lines, "\n> ")} {
			before := 0
			if strict {
				before = alarms(bus, alarm.Alarm)
			}
			if code := post(body); code != http.StatusForbidden {
				t.Errorf("strict %v, %s: status %d", strict, name, code)
			}
			if strict && alarms(bus, alarm.Alarm) != before+1 {
				t.Errorf("%s: %d alarms", name, alarms(bus, alarm.Alarm)-before)
			}
		}
		if up.count() != 0 {
			t.Errorf("strict %v: %d requests reached the service", strict, up.count())
		}
		if code := post(image); code != http.StatusOK {
			t.Errorf("strict %v, what nobody judged: status %d", strict, code)
		}
		e := New(w.limited)
		h := &handler{e: e, rules: e.rules(), d: gateway.Destination{Host: "git.test"}}
		if h.checkObject("+"+strings.Join(lines, "\n+")) == nil {
			t.Errorf("strict %v: a push with it goes out", strict)
		}
		if blk := h.checkObject(image); blk != nil {
			t.Errorf("strict %v: a push of what nobody judged: %s", strict, blk.reason)
		}
		testkit.AssertNoLeak(t, w.logs.String(), "the logs", v, key)
	}
}

// A binary response is cut off before a part of a large value goes on.
func TestLargeValueInBinaryResponse(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	v := testkit.Entropy(9000, 2104)
	if _, err := w.engine.RedactAs(v, marker.Token, "test", store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
		t.Fatal(err)
	}
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/octet-stream")
		body := "\x00\x01\xff" + v[17:3000] + "\x00"
		for i := 0; i < len(body); i += 5 {
			rw.Write([]byte(body[i:min(i+5, len(body))]))
			rw.(http.Flusher).Flush()
		}
	})
	_, body, err := w.get(endpoint("https", "files.test", up, "/"), nil)
	if err == nil {
		t.Error("the response was delivered whole")
	}
	testkit.AssertNoLeak(t, body, "the response", v)
}
