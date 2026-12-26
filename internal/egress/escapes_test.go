package egress

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// projected gives the engine a file of the user's, and returns what the sandbox reads.
func (w *world) projected(name, text string) string {
	w.t.Helper()
	res, err := w.engine.RedactFile(name, text, detect.ProfileDefault, store.Origin{Source: store.SourceFile, Ref: name})
	if err != nil {
		w.t.Fatal(err)
	}
	return res.Text
}

// The sandbox has one marker for a password that .env has as it is and a URL in escapes.
// A server gets it as a program without the proxy would have sent it: with the URL's
// escapes in the password of a URL, wherever that is in the request, and else without.
func TestEscapesOnTheWire(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) { io.WriteString(rw, "ok") })
	pw := testkit.Entropy(9, 8301) + "/!" + testkit.Entropy(8, 8302) + "@%4"
	inURL := strings.Replace(neturl.QueryEscape(pw), "%2F", "%2f", 1) // no Go program writes it so: it is the project's
	projected := w.projected(".env", "DB_PASSWORD="+pw+"\nDATABASE_URL=postgres://app:"+inURL+"@db.test/app\n")
	ms := marker.FindAll(projected)
	if len(ms) != 2 || ms[0].ID != ms[1].ID {
		t.Fatalf("the sandbox reads %q", projected)
	}
	mk := projected[ms[0].Start:ms[0].End]
	old, _ := w.store.Find(inURL)
	w.store.Queue(store.Approval{ID: ms[0].ID, Host: "api.test", Position: PosBodyB64.String()})
	if err := w.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	esc := neturl.QueryEscape
	for name, mk := range map[string]string{"the marker": mk, "that of before": old.Marker()} {
		url := "postgres://app:" + mk + "@db.test/app"
		want := "postgres://app:" + inURL + "@db.test/app"
		send := func(path, contentType, body string, hdr map[string]string) (*http.Request, string) {
			t.Helper()
			if hdr == nil {
				hdr = map[string]string{}
			}
			hdr["Content-Type"] = contentType
			resp, _, err := w.do("POST", endpoint("https", "api.test", up, path), hdr, body)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("%s, %s: %v %v", name, contentType, resp, err)
			}
			return up.last(t)
		}
		is := func(where, got, want string) {
			t.Helper()
			if got != want {
				t.Errorf("%s, %s: the server gets %q, want %q", name, where, got, want)
			}
		}
		doc, _ := json.Marshal(map[string]string{"password": mk, "url": url, "both": mk + " " + url,
			"next": "https://web.test/login?to=" + esc(url), "b64": base64.StdEncoding.EncodeToString([]byte("p=" + mk + "\nurl=" + url + "\n"))})
		r, sent := send("/a/"+mk+"?plain="+mk+"&url="+esc(url)+"&bare="+url, "application/json", strings.ReplaceAll(string(doc), "/", `\/`), map[string]string{
			"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("app:"+mk)), "X-Database-Url": url, "X-Password": mk})
		q := r.URL.Query()
		is("a field of the query", q.Get("plain"), pw)
		is("a URL in the query", q.Get("url"), want)
		is("a URL in the query without escapes of its own", q.Get("bare"), want)
		is("the path", r.URL.Path, "/a/"+pw)
		_, basic, _ := r.BasicAuth()
		is("Basic", basic, pw)
		is("a header", r.Header.Get("X-Password"), pw)
		is("a URL in a header", r.Header.Get("X-Database-Url"), want)
		var got struct{ Password, URL, Both, Next, B64 string }
		if err := json.Unmarshal([]byte(sent), &got); err != nil {
			t.Fatalf("%q: %v", sent, err)
		}
		is("a field", got.Password, pw)
		is("a URL in a field", got.URL, want)
		is("both in a field", got.Both, pw+" "+want)
		if u, err := neturl.Parse(got.Next); err != nil || u.Query().Get("to") != want {
			t.Errorf("%s: a URL in another's query is %q, %v", name, got.Next, err)
		}
		b, _ := base64.StdEncoding.DecodeString(got.B64)
		is("base64", string(b), "p="+pw+"\nurl="+want+"\n")

		_, sent = send("/form", "application/x-www-form-urlencoded", "password="+mk+"&url="+esc(url), nil)
		form, err := neturl.ParseQuery(sent)
		if err != nil {
			t.Fatal(err)
		}
		is("a form", form.Get("password"), pw)
		is("a URL in a form", form.Get("url"), want)
		_, sent = send("/yaml", "application/apply-patch+yaml", "password: "+mk+"\nurl: "+url+"\n", nil)
		is("text", sent, "password: "+pw+"\nurl: "+want+"\n")
	}
	testkit.AssertNoLeak(t, w.logs.String(), "logs", pw, inURL)
}

// A URL that the sandbox makes of a password that no URL of the project has gets the
// escapes that a program gives it: a server reads the password in it.
func TestEscapesOfANewURL(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) { io.WriteString(rw, "ok") })
	pw := testkit.Entropy(9, 8311) + "/#" + testkit.Entropy(8, 8312) + " @[%41"
	projected := w.projected("app.yml", "db:\n  password: \""+pw+"\"\n")
	ms := marker.FindAll(projected)
	if len(ms) != 1 {
		t.Fatalf("the sandbox reads %q", projected)
	}
	mk := projected[ms[0].Start:ms[0].End]
	resp, _, err := w.do("POST", endpoint("https", "api.test", up, "/"), map[string]string{"Content-Type": "application/json"}, `{"url":"postgres://app:`+mk+`@db.test/app"}`)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	var got struct{ URL string }
	_, sent := up.last(t)
	json.Unmarshal([]byte(sent), &got)
	if u, err := neturl.Parse(got.URL); err != nil {
		t.Errorf("the server can't read %q: %v", got.URL, err)
	} else if have, _ := u.User.Password(); have != pw || u.Host != "db.test" {
		t.Errorf("the server reads the password %q for %q", have, u.Host)
	}
}

// A server that has the password answers with it, as it is and in a URL: the sandbox gets
// the marker that its files have, so what it compares is the same.
func TestEscapesInAnAnswer(t *testing.T) {
	w := newWorld(t, allowAll, nil)
	pw := testkit.Entropy(9, 8321) + "/!" + testkit.Entropy(8, 8322) + "@x"
	mk := strings.TrimSuffix(strings.TrimPrefix(w.projected(".env", "DB_PASSWORD="+pw+"\n"), "DB_PASSWORD="), "\n")
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(map[string]string{"password": pw, "url": "postgres://app:" + neturl.QueryEscape(pw) + "@db.test/app"})
	})
	_, body, err := w.do("GET", endpoint("https", "api.test", up, "/"), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, body, "the answer", pw, neturl.QueryEscape(pw))
	if want := `{"password":"` + mk + `","url":"postgres://app:` + mk + `@db.test/app"}` + "\n"; body != want {
		t.Errorf("the sandbox gets %q, want %q", body, want)
	}
}

// What the user allows for a password holds for it in either form, and for no other host,
// and no other place: neither form is a way to a server that the other may not go to.
func TestEscapesAskOnce(t *testing.T) {
	w := newWorld(t, gateway.PolicyConfig{Mode: gateway.ModeParanoid, Allow: []string{"*.test:*"}}, nil)
	up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) { io.WriteString(rw, "ok") })
	pw := testkit.Entropy(9, 8331) + "/" + testkit.Entropy(8, 8332) + "@x"
	inURL := neturl.QueryEscape(pw)
	w.projected("app.yml", "db:\n  password: "+pw+"\n  url: postgres://app:"+inURL+"@db.test/app\n")
	forms := map[string]string{}
	for form, v := range map[string]string{"as it is": pw, "in escapes": inURL} {
		e, ok := w.store.Find(v)
		if !ok {
			t.Fatalf("%s: not in the store", form)
		}
		forms[form] = e.Marker()
	}
	try := func(host, mk string) int {
		t.Helper()
		resp, _, err := w.do("POST", endpoint("https", host, up, "/"), map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("app:"+mk))}, "")
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	for form, mk := range forms {
		if got := try("api.test", mk); got == 200 {
			t.Errorf("%s: sent before anyone allowed it", form)
		}
	}
	if q := w.store.Pending(); len(q) != 1 {
		t.Errorf("the user is asked %d times for one password: %+v", len(q), q)
	}
	if err := w.store.Decide(0, true); err != nil {
		t.Fatal(err)
	}
	for form, mk := range forms {
		if got := try("api.test", mk); got != 200 {
			t.Errorf("%s: refused, though the user allowed the password: %d", form, got)
		}
		if got := try("evil.test", mk); got == 200 {
			t.Errorf("%s: sent to a host that nobody allowed it for", form)
		}
	}
}
