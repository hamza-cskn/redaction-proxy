package egress

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"redactproxy/internal/testkit"
)

// What a host issued goes back to it in an OAuth form field unasked: a
// refresh token that changes with every use is traded five times and
// nobody is asked. In another field, or toward another host, it stays
// with the user.
func TestRefreshTokenRotation(t *testing.T) {
	w := strictKubeWorld(t, nil)
	var mu sync.Mutex
	n, current := 0, ""
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		r.ParseForm()
		if r.URL.Path == "/token" && (r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != current) {
			http.Error(rw, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		n++
		current = "rt-" + testkit.Entropy(48, uint64(100+n))
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"token_type":"Bearer","expires_in":3599,"access_token":"at-`+testkit.Entropy(40, uint64(200+n))+`","refresh_token":"`+current+`"}`)
	})
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	refresh := func(body string) string {
		t.Helper()
		var tok struct {
			Refresh string `json:"refresh_token"`
		}
		if json.Unmarshal([]byte(body), &tok) != nil || !strings.HasPrefix(tok.Refresh, "__redacted_") {
			t.Fatalf("the sandbox got %s", body)
		}
		return tok.Refresh
	}
	_, body, err := w.do(http.MethodPost, endpoint("https", "login.test", up, "/device"), form, "client_id=app")
	if err != nil {
		t.Fatal(err)
	}
	rt := refresh(body)
	for i := 0; i < 5; i++ {
		resp, body, err := w.do(http.MethodPost, endpoint("https", "login.test", up, "/token"), form,
			url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}}.Encode())
		if err != nil || resp.StatusCode != 200 || len(w.store.Pending()) != 0 {
			t.Fatalf("refresh %d: %v %s %v, pending %+v", i, resp, body, err, w.store.Pending())
		}
		rt = refresh(body)
	}
	for name, c := range map[string]struct{ host, field string }{"another field": {"login.test", "note"}, "another host": {"other.test", "refresh_token"}} {
		before := up.count()
		resp, _, err := w.do(http.MethodPost, endpoint("https", c.host, up, "/token"), form, url.Values{"grant_type": {"refresh_token"}, c.field: {rt}}.Encode())
		if err != nil || resp.StatusCode != http.StatusForbidden || up.count() != before {
			t.Errorf("%s: %v %v", name, resp, err)
		}
	}
	if ps := w.store.Pending(); len(ps) != 2 {
		t.Errorf("want both asked: %+v", ps)
	}
}

// A device authorization response (RFC 8628): the device code is the
// secret the tokens are handed out for, and the sandbox gets a marker; the
// user code is for the user to type, and stays. The sandbox polls the
// token endpoint with the marker, and the host that issued the code gets
// it back unasked; another host does not.
func TestDeviceCode(t *testing.T) {
	w := strictKubeWorld(t, nil)
	code := "dc-" + testkit.Entropy(48, 301)
	var mu sync.Mutex
	got := ""
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		r.ParseForm()
		rw.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/device" {
			io.WriteString(rw, `{"user_code":"WDJB-MJHT","device_code":"`+code+`","verification_uri":"https://login.test/device","expires_in":900,"interval":5}`)
			return
		}
		got = r.PostForm.Get("device_code")
		io.WriteString(rw, `{"error":"authorization_pending"}`)
	})
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	_, body, err := w.do(http.MethodPost, endpoint("https", "login.test", up, "/device"), form, "client_id=app")
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, body, "the device authorization response", code)
	var dev struct {
		User   string `json:"user_code"`
		Device string `json:"device_code"`
	}
	if json.Unmarshal([]byte(body), &dev) != nil || dev.User != "WDJB-MJHT" || !strings.HasPrefix(dev.Device, "__redacted_") {
		t.Fatalf("the sandbox got %s", body)
	}
	poll := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "client_id": {"app"}, "device_code": {dev.Device}}.Encode()
	resp, body, err := w.do(http.MethodPost, endpoint("https", "login.test", up, "/token"), form, poll)
	if err != nil || resp.StatusCode != 200 || got != code || len(w.store.Pending()) != 0 {
		t.Fatalf("the poll: %v %s %v, the host got %q, pending %+v", resp, body, err, got, w.store.Pending())
	}
	before := up.count()
	resp, _, err = w.do(http.MethodPost, endpoint("https", "other.test", up, "/token"), form, poll)
	if err != nil || resp.StatusCode != http.StatusForbidden || up.count() != before || len(w.store.Pending()) != 1 {
		t.Fatalf("another host: %v %v, pending %+v", resp, err, w.store.Pending())
	}
}
