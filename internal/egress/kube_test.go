package egress

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

var kubePolicy = gateway.PolicyConfig{Allow: []string{"*.test:*"}}

// strictKubeWorld is strictWorld where k8s.test is a Kubernetes API
// server, with tweak, if any, applied too.
func strictKubeWorld(t *testing.T, tweak func(*Config)) *world {
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return newWorld(t, kubePolicy, func(c *Config) {
		c.Strict, c.Alarms = true, bus
		c.KubeAPI = func(host string) bool { return host == "k8s.test" }
		if tweak != nil {
			tweak(c)
		}
	})
}

// noKubeLeak fails when got holds secret in clear or in base64.
func noKubeLeak(t *testing.T, got, where string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		testkit.AssertNoLeak(t, got, where, s)
		testkit.AssertNoLeak(t, got, where+" (base64)", base64.StdEncoding.EncodeToString([]byte(s)))
	}
}

// helmRelease is a helm release as helm stores it in its Secret's data:
// base64 of gzip of the release's JSON, which the API server then encodes
// in base64 again as any Secret's data.
func helmRelease(t *testing.T, password string) (inner, outer string) {
	t.Helper()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"name":"web","chart":{"metadata":{"name":"web"}},"config":{"db":{"password":"` + password + `"}},"version":1}`))
	zw.Close()
	inner = base64.StdEncoding.EncodeToString(gz.Bytes())
	return inner, base64.StdEncoding.EncodeToString([]byte(inner))
}

// A Secret from the API server never brings its data into the sandbox,
// however plain the value: each data value becomes base64 of a marker, so
// a typed client still decodes it, stringData and any value that isn't a
// string become markers, and the last applied configuration kubectl keeps
// in an annotation stays JSON with its data and stringData redacted. So
// it is in a SecretList, a List and a Table's rows; a helm release is
// redacted inside.
func TestKubeSecretResponse(t *testing.T) {
	weak := "letmein-2024"
	weakB64 := base64.StdEncoding.EncodeToString([]byte(weak))
	applied := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"stringData":{"conn":"plain-conn-2024"}}` + "\n"
	secret := `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db","annotations":{"kubectl.kubernetes.io/last-applied-configuration":` +
		strconv.Quote(applied) + `}},"type":"Opaque","data":{"conn":"` + weakB64 + `"}}`
	helmPW := testkit.Entropy(20, 71)
	_, outer := helmRelease(t, helmPW)
	for _, tc := range []struct {
		name, body string
		secrets    []string
		check      func(t *testing.T, got string)
	}{
		{"secret", secret, []string{weak, "plain-conn-2024"}, func(t *testing.T, got string) {
			var s struct {
				Metadata struct {
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
				Data map[string]string `json:"data"`
			}
			if err := json.Unmarshal([]byte(got), &s); err != nil {
				t.Fatalf("not JSON: %v\n%s", err, got)
			}
			dec, err := base64.StdEncoding.DecodeString(s.Data["conn"])
			if ms := marker.FindAll(string(dec)); err != nil || len(ms) != 1 || ms[0].Start != 0 || ms[0].End != len(dec) {
				t.Errorf("data value %q: want base64 of a marker", s.Data["conn"])
			}
			last := s.Metadata.Annotations["kubectl.kubernetes.io/last-applied-configuration"]
			if !json.Valid([]byte(last)) || len(marker.FindAll(last)) != 1 {
				t.Errorf("last applied configuration: %q", last)
			}
		}},
		{"stringData and values that aren't strings",
			`{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"stringData":{"pw":"plain-pass-2024"},"data":{"n":987654321012,"o":{"x":"nested-pass-2024"}}}`,
			[]string{"plain-pass-2024", "987654321012", "nested-pass-2024"}, nil},
		{"secret list", `{"kind":"SecretList","apiVersion":"v1","metadata":{},"items":[{"metadata":{"name":"db"},"type":"Opaque","data":{"conn":"` + weakB64 + `"}}]}`,
			[]string{weak}, nil},
		{"list", `{"kind":"List","apiVersion":"v1","items":[{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"conn":"` + weakB64 + `"}}]}`,
			[]string{weak}, nil},
		{"table rows with objects", `{"kind":"Table","apiVersion":"meta.k8s.io/v1","columnDefinitions":[{"name":"Name","type":"string"}],"rows":[{"cells":["db"],"object":{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"conn":"` + weakB64 + `"}}}]}`,
			[]string{weak}, nil},
		{"kind in unicode escapes", `{"kin\u0064":"Secr\u0065t","apiVersion":"v1","metadata":{"name":"db"},"data":{"conn":"` + weakB64 + `"}}`,
			[]string{weak}, nil},
		{"data twice", `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"a":"QUFBQUFBQUE="},"data":{"conn":"` + weakB64 + `"}}`,
			[]string{weak}, nil},
		{"kind twice", `{"kind":"ConfigMap","kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"conn":"` + weakB64 + `"}}`,
			[]string{weak}, nil},
		{"helm release", `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"sh.helm.release.v1.web.v1"},"type":"helm.sh/release.v1","data":{"release":"` + outer + `"}}`,
			[]string{helmPW}, nil}, // redacted inside: kubehelm_test.go
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := strictKubeWorld(t, nil)
			up := w.serve(true, jsonHandler(tc.body))
			resp, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("%v %v", resp, err)
			}
			noKubeLeak(t, got, tc.name, tc.secrets...)
			if !json.Valid([]byte(got)) {
				t.Errorf("not JSON any more: %s", got)
			}
			if tc.check != nil {
				tc.check(t, got)
			}
		})
	}
}

// A body that names a Secret but can't be read as JSON is cut off: its
// data can't be found by structure.
func TestKubeSecretBrokenJSON(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	w := strictKubeWorld(t, nil)
	up := w.serve(true, jsonHandler(`{"kind":"Secret","apiVersion":"v1","data":{"conn":"`+weak+`"}`))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
	if err == nil && strings.Contains(got, weak) {
		t.Errorf("a Secret that isn't valid JSON passed: %s", got)
	}
}

// A body over the text buffer that holds Secrets is still redacted by
// their structure, whatever wraps them, never streamed through as text;
// one that shows a Secret only past the buffer, or in a stream, is cut off.
func TestKubeLargeSecrets(t *testing.T) {
	weak := "letmein-2024"
	weakB64 := base64.StdEncoding.EncodeToString([]byte(weak))
	item := func(i int, kind string) string {
		return `{` + kind + `"metadata":{"name":"s` + strconv.Itoa(i) + `"},"type":"Opaque","data":{"conn":"` + weakB64 + `","pad":"` + strings.Repeat("A", 64) + `"}}`
	}
	var list, rows []string
	for i := 0; i < 40; i++ {
		list = append(list, item(i, ""))
		rows = append(rows, `{"cells":["s`+strconv.Itoa(i)+`"],"object":`+item(i, `"kind":"Secret","apiVersion":"v1",`)+`}`)
	}
	pad := `{"kind":"ConfigMap","metadata":{"name":"pad"},"data":{"x":"` + strings.Repeat("word ", 1000) + `"}}`
	for _, tc := range []struct {
		name, contentType, body string
		whole                   bool // redacted by structure, not cut off
	}{
		{"secret list", "application/json", `{"kind":"SecretList","apiVersion":"v1","metadata":{},"items":[` + strings.Join(list, ",") + `]}`, true},
		{"table", "application/json", `{"kind":"Table","apiVersion":"meta.k8s.io/v1","rows":[` + strings.Join(rows, ",") + `]}`, true},
		{"secret past the buffer", "application/json", `{"kind":"List","apiVersion":"v1","items":[` + pad + `,` + item(0, `"kind":"Secret","apiVersion":"v1",`) + `]}`, false},
		{"event stream", "text/event-stream", "data: " + item(0, `"kind":"Secret","apiVersion":"v1",`) + "\n\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := strictKubeWorld(t, func(c *Config) { c.BufferLimit = 2048 })
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", tc.contentType)
				io.WriteString(rw, tc.body)
			})
			_, got, _ := w.get(endpoint("https", "k8s.test", up, "/api/v1/secrets"), nil)
			noKubeLeak(t, got, tc.name, weak)
			if tc.whole && !strings.Contains(got, `"conn":"X19y`) {
				t.Errorf("not redacted by structure: %.300s", got)
			}
		})
	}
}

// The API server answers in YAML when asked. A Secret in YAML can't be
// redacted by its structure here, so a body that holds one is cut off.
func TestKubeSecretYAML(t *testing.T) {
	weak := "letmein-2024"
	weakB64 := base64.StdEncoding.EncodeToString([]byte(weak))
	for name, body := range map[string]string{
		"secret":                             "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque\ndata:\n  conn: " + weakB64 + "\n",
		"list":                               "apiVersion: v1\nitems:\n- apiVersion: v1\n  data:\n    conn: " + weakB64 + "\n  kind: Secret\n  metadata:\n    name: db\nkind: SecretList\n",
		"quoted":                             "apiVersion: v1\nkind: \"Secret\"\nstringData:\n  conn: '" + weak + "'\n",
		"flow":                               "{apiVersion: v1, kind: Secret, stringData: {conn: " + weak + "}}\n",
		"tagged":                             "apiVersion: v1\nkind: !!str Secret\nstringData:\n  conn: " + weak + "\n",
		"escaped":                            "apiVersion: v1\nkind: \"Secr\\u0065t\"\nstringData:\n  conn: " + weak + "\n",
		"table, last applied as a block":     "apiVersion: meta.k8s.io/v1\nkind: Table\nrows:\n- cells:\n  - db\n  object:\n    kind: PartialObjectMetadata\n    metadata:\n      annotations:\n        kubectl.kubernetes.io/last-applied-configuration: |\n          {\"apiVersion\":\"v1\",\"data\":{\"conn\":\"" + weakB64 + "\"},\"kind\":\"Secret\",\"metadata\":{\"name\":\"db\"}}\n      name: db\n",
		"metadata list, last applied quoted": "apiVersion: meta.k8s.io/v1\nitems:\n- metadata:\n    annotations:\n      kubectl.kubernetes.io/last-applied-configuration: \"{\\\"apiVersion\\\":\\\"v1\\\",\\\"stringData\\\":{\\\"conn\\\":\\\"" + weak + "\\\"},\\\"kind\\\":\\\"Secret\\\"}\\n\"\n    name: db\nkind: PartialObjectMetadataList\n",
	} {
		t.Run(name, func(t *testing.T) {
			w := strictKubeWorld(t, nil)
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "application/yaml")
				io.WriteString(rw, body)
			})
			_, got, _ := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), map[string]string{"Accept": "application/yaml"})
			noKubeLeak(t, got, name, weak)
		})
	}
}

// kubectl get secrets asks for a Table whose rows carry only metadata:
// the last applied configuration kubectl keeps in an annotation still
// holds the Secret's data, in a JSON string. It is redacted the same way,
// in a whole body and in a watch event.
func TestKubeSecretMetadataOnly(t *testing.T) {
	weak := "letmein-2024"
	applied := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"data":{"conn":"` + base64.StdEncoding.EncodeToString([]byte(weak)) + `"},"stringData":{"pw":"plain-pass-2024"}}` + "\n"
	meta := `{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"db","annotations":{"kubectl.kubernetes.io/last-applied-configuration":` + strconv.Quote(applied) + `}}}`
	t.Run("table", func(t *testing.T) {
		w := strictKubeWorld(t, nil)
		up := w.serve(true, jsonHandler(`{"kind":"Table","apiVersion":"meta.k8s.io/v1","rows":[{"cells":["db"],"object":`+meta+`}]}`))
		_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets"), nil)
		if err != nil {
			t.Fatal(err)
		}
		noKubeLeak(t, got, "table", weak, "plain-pass-2024")
	})
	t.Run("watch", func(t *testing.T) {
		w := strictKubeWorld(t, nil)
		br := openStream(t, w, "/api/v1/namespaces/default/secrets?watch=1", "application/json;stream=watch", `{"type":"ADDED","object":`+meta+`}`+"\n")
		noKubeLeak(t, mustLine(t, br), "watch", weak, "plain-pass-2024")
	})
}

// A Secret's keys that name no secret (namespace, username, host, ...)
// have their values replaced in the Secret like any other, but the
// values aren't matched elsewhere: "default" and "postgres" stay ordinary
// words in paths, bodies and other responses. A secret value from the same
// Secret is matched and refused as before.
func TestKubeSecretPlainKeysHiddenNotMatched(t *testing.T) {
	bus := alarm.New(alarm.Config{FreezeAfter: 100, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	w := newWorld(t, kubePolicy, func(c *Config) { c.Strict, c.Alarms = true, bus })
	token := testkit.Entropy(40, 501)
	pw := testkit.Entropy(20, 502)
	sa := `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"default-token-abcde","namespace":"default"},"type":"kubernetes.io/service-account-token","data":{"namespace":"` +
		base64.StdEncoding.EncodeToString([]byte("default")) + `","token":"` + base64.StdEncoding.EncodeToString([]byte(token)) + `"}}`
	db := `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db","namespace":"default"},"type":"Opaque","data":{"username":"` +
		base64.StdEncoding.EncodeToString([]byte("postgres")) + `","host":"` + base64.StdEncoding.EncodeToString([]byte("db.default.svc")) + `","password":"` + base64.StdEncoding.EncodeToString([]byte(pw)) + `"}}`
	for _, body := range []string{sa, db} {
		up := w.serve(true, jsonHandler(body))
		_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		noKubeLeak(t, got, "secret", "postgres", token, pw)
		if !strings.Contains(got, `"name":"default-token-abcde"`) && !strings.Contains(got, `"name":"db"`) {
			t.Errorf("metadata.name changed: %s", got)
		}
	}
	before := len(bus.Recent(0))
	pods := `{"kind":"PodList","apiVersion":"v1","items":[{"metadata":{"name":"web","namespace":"default"},"spec":{"containers":[{"name":"db","image":"postgres:16"}]}}]}`
	up := w.serve(true, jsonHandler(pods))
	resp, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/pods"), nil)
	if err != nil || resp.StatusCode != 200 || !strings.Contains(got, `"namespace":"default"`) || !strings.Contains(got, `"image":"postgres:16"`) {
		t.Fatalf("pods: %v %v %s", resp, err, got)
	}
	if r, _ := up.last(t); r.URL.Path != "/api/v1/namespaces/default/pods" {
		t.Errorf("upstream path %q", r.URL.Path)
	}
	resp, _, err = w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/pods"),
		map[string]string{"Content-Type": "application/json"}, `{"kind":"Pod","spec":{"containers":[{"image":"postgres:16"}]}}`)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("post: %v %v", resp, err)
	}
	if _, sent := up.last(t); !strings.Contains(sent, `"image":"postgres:16"`) {
		t.Errorf("upstream got %s", sent)
	}
	if n := len(bus.Recent(0)); n != before {
		t.Errorf("%d alarms for ordinary words", n-before)
	}
	// The secrets of the same Secrets are still matched and refused.
	for _, v := range []string{pw, token} {
		resp, _, _ = w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/configmaps"),
			map[string]string{"Content-Type": "text/plain"}, "v "+v)
		if _, sent := up.last(t); strings.Contains(sent, v) {
			t.Errorf("a secret value left in clear (status %d)", resp.StatusCode)
		}
	}
}

// Over the text buffer, a Secret named only late, after its data (a last
// applied configuration puts kind after data; YAML can put a list's kind
// last), still never passes: the body is read whole, up to its limit,
// before any of it goes out.
func TestKubeLateSecretOverBuffer(t *testing.T) {
	pw := "plain value"
	var keys, items []string
	for i := 0; i < 2000; i++ {
		v := base64.StdEncoding.EncodeToString([]byte(pw + "-" + strconv.Itoa(1000+i)))
		keys = append(keys, `"k`+strconv.Itoa(i)+`":"`+v+`"`)
		items = append(items, "- data:\n    pw: "+v+"\n  metadata:\n    name: s"+strconv.Itoa(i)+"\n")
	}
	applied, _ := json.Marshal(`{"apiVersion":"v1","data":{` + strings.Join(keys, ",") + `},"kind":"Secret","metadata":{"name":"db"}}`)
	var rows []string
	for i := 0; i < 200; i++ {
		rows = append(rows, `{"cells":["s`+strconv.Itoa(i)+`"],"object":{"kind":"PartialObjectMetadata","metadata":{"name":"s`+strconv.Itoa(i)+`"}}}`)
	}
	rows = append(rows, `{"cells":["db"],"object":{"kind":"PartialObjectMetadata","metadata":{"name":"db","annotations":{"kubectl.kubernetes.io/last-applied-configuration":`+string(applied)+`}}}}`)
	for _, tc := range []struct{ name, ct, body string }{
		{"json table, applied late", "application/json", `{"kind":"Table","apiVersion":"meta.k8s.io/v1","rows":[` + strings.Join(rows, ",") + `]}`},
		{"yaml list, kind last", "application/yaml", "apiVersion: v1\nitems:\n" + strings.Join(items, "") + "kind: SecretList\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := strictKubeWorld(t, func(c *Config) { c.BufferLimit = 4096 })
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", tc.ct)
				io.WriteString(rw, tc.body)
			})
			_, got, _ := w.get(endpoint("https", "k8s.test", up, "/api/v1/secrets"), nil)
			for i := 0; i < 2000; i++ {
				if strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(pw+"-"+strconv.Itoa(1000+i)))) {
					t.Fatalf("value %d passed (%d bytes out)", i, len(got))
				}
			}
		})
	}
}

// A Secret printed in a log, pretty or on one line, with lines around it,
// is found in the text and redacted by its structure, its data or its last
// applied configuration; a mention that names a Secret but isn't one keeps
// the log as it is. One that can't be read as JSON cuts the log off.
func TestKubeSecretInLogText(t *testing.T) {
	weak := "letmein-2024"
	weakB64 := base64.StdEncoding.EncodeToString([]byte(weak))
	applied, _ := json.Marshal(`{"apiVersion":"v1","data":{"conn":"` + weakB64 + `"},"kind":"Secret"}`)
	for _, tc := range []struct{ name, body string }{
		{"pretty, lines after", "starting\n{\n  \"kind\": \"Secret\",\n  \"data\": {\n    \"conn\": \"" + weakB64 + "\"\n  }\n}\nnext line\nmore\n"},
		{"one line in a log line", `2026-01-01 INFO got {"kind":"Secret","apiVersion":"v1","data":{"conn":"` + weakB64 + `"}} from cache` + "\n"},
		{"metadata in a log line", `dump {"kind":"PartialObjectMetadata","metadata":{"annotations":{"kubectl.kubernetes.io/last-applied-configuration":` + string(applied) + `}}} end` + "\n"},
		{"broken", "got {\"kind\":\"Secret\",\"data\":{\"conn\":\"" + weakB64 + "\"\nnext\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := strictKubeWorld(t, nil)
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "text/plain")
				io.WriteString(rw, tc.body)
			})
			_, got, _ := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/pods/web/log"), nil)
			noKubeLeak(t, got, tc.name, weak)
		})
	}
	w := strictKubeWorld(t, nil)
	mention := `audit: {"kind":"Secret","name":"x"} and more` + "\n"
	up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		io.WriteString(rw, mention)
	})
	if _, got, err := w.get(endpoint("https", "k8s.test", up, "/log"), nil); err != nil || !strings.Contains(got, "and more") {
		t.Errorf("a mention: %q %v", got, err)
	}
}

// A watch read whole is several JSON events, no one JSON document: its Secrets are still redacted by
// structure, event by event, and the rest passes. An object that merely
// names the Secret kind (the API's resource list) comes back byte for byte.
func TestKubeSecretsInJSONStreamReadWhole(t *testing.T) {
	weak := "letmein-2024"
	ev := `{"type":"ADDED","object":{"kind":"Secret","apiVersion":"v1","metadata":{"name":"a"},"data":{"pw":"` + base64.StdEncoding.EncodeToString([]byte(weak)) + `"}}}` + "\n"
	w := strictKubeWorld(t, nil)
	up := w.serve(true, jsonHandler(ev+ev))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/secrets"), nil)
	if err != nil || strings.Count(got, "\n") != 2 {
		t.Fatalf("whole watch: %q %v", got, err)
	}
	noKubeLeak(t, got, "whole watch", weak)

	list := "{\n  \"kind\": \"APIResourceList\",\n  \"resources\": [ {\"name\":\"secrets\",\"kind\":\"Secret\",\"verbs\":[\"get\"],\"u\":\"\\/\"} ]\n}\n"
	up = w.serve(true, jsonHandler(list))
	if _, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1"), nil); err != nil || got != list {
		t.Errorf("resource list changed: %q %v", got, err)
	}
}

// A known gap: a Secret as JSON inside a string other than the last
// applied configuration (a ConfigMap value, another annotation) is found
// by the check but not redacted by structure; only default redaction sees
// its data.
func TestKubeSecretInOtherStringGap(t *testing.T) {
	weak := "letmein-2024"
	inner, _ := json.Marshal(`{"kind":"Secret","apiVersion":"v1","data":{"conn":"` + base64.StdEncoding.EncodeToString([]byte(weak)) + `"}}`)
	w := strictKubeWorld(t, nil)
	up := w.serve(true, jsonHandler(`{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"c"},"data":{"backup.json":`+string(inner)+`}}`))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/configmaps/c"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, leaked := testkit.FindLeak(got, base64.StdEncoding.EncodeToString([]byte(weak)))
	testkit.Check(t, testkit.Leak, !leaked, "a Secret inside a ConfigMap value passed: %s", got)
}

// Past the text buffer, only a Kubernetes API host's body waits to be read
// whole: any other host's streams through as on main, with no wait.
func TestLargeBodyWaitsOnlyFromKubeAPI(t *testing.T) {
	for _, tc := range []struct {
		host string
		wait bool
	}{{"other.test", false}, {"k8s.test", true}} {
		t.Run(tc.host, func(t *testing.T) {
			w := strictKubeWorld(t, func(c *Config) { c.BufferLimit = 4096 })
			done := make(chan struct{})
			up := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "text/plain")
				io.WriteString(rw, strings.Repeat("an ordinary line of text\n", 1000))
				rw.(http.Flusher).Flush()
				<-done
			})
			got := make(chan bool, 1)
			go func() {
				req, _ := http.NewRequest(http.MethodGet, endpoint("https", tc.host, up, "/data"), nil)
				resp, err := w.client.Transport.RoundTrip(req)
				if err != nil {
					got <- false
					return
				}
				defer resp.Body.Close()
				n, _ := resp.Body.Read(make([]byte, 64))
				got <- n > 0
			}()
			patience := time.Minute
			if tc.wait {
				patience = time.Second
			}
			select {
			case ok := <-got:
				if tc.wait || !ok {
					t.Errorf("data arrived: %v, want a wait: %v", ok, tc.wait)
				}
			case <-time.After(patience):
				if !tc.wait {
					t.Error("nothing arrived before the body ended")
				}
			}
			close(done)
		})
	}
}

// A Secret's value is hidden whole, and what the engine finds inside it is
// learned too, so the inner secret is hidden when it shows bare later: a
// password inside a connection string or a key=value text, under any key,
// allowlisted ones included, in data, stringData or the last applied
// configuration. (A value the engine finds nothing in, alone, isn't
// learned here either, as on main.)
func TestKubeSecretInnerValuesLearned(t *testing.T) {
	pw := "Sup3rS3cretPw99x"
	for _, c := range []struct{ name, key, val, inner string }{
		{"url under host", "host", "postgres://app:" + pw + "@db.internal:5432/app", pw},
		{"ado under database", "database", "Server=db;User Id=sa;Password=" + pw + ";", pw},
		{"key=value under hostname", "hostname", "password=" + pw, pw},
		{"url under dsn", "dsn", "postgres://app:" + pw + "@db.internal:5432/app", pw},
	} {
		jv, _ := json.Marshal(c.val)
		la, _ := json.Marshal(`{"apiVersion":"v1","kind":"Secret","stringData":{"` + c.key + `":` + string(jv) + `}}`)
		for form, sec := range map[string]string{
			"data":         `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"` + c.key + `":"` + base64.StdEncoding.EncodeToString([]byte(c.val)) + `"}}`,
			"stringData":   `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"stringData":{"` + c.key + `":` + string(jv) + `}}`,
			"last-applied": `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db","annotations":{"kubectl.kubernetes.io/last-applied-configuration":` + string(la) + `}}}`,
		} {
			for _, host := range []string{"other.test", "k8s.test"} {
				w := strictKubeWorld(t, nil)
				up := w.serve(true, jsonHandler(sec))
				if _, _, err := w.get(endpoint("https", host, up, "/api/v1/namespaces/default/secrets/db"), nil); err != nil {
					t.Fatal(err)
				}
				up2 := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
					rw.Header().Set("Content-Type", "text/plain")
					io.WriteString(rw, "2024-01-01 12:00:00 worker started, seen "+c.inner+" in cfg; done\n")
				})
				_, got, _ := w.get(endpoint("https", host, up2, "/api/v1/namespaces/default/pods/web/log"), nil)
				if _, leaked := testkit.FindLeak(got, c.inner); leaked {
					t.Errorf("%s, %s, %s: the inner value shows bare later: %s", c.name, form, host, got)
				}
			}
		}
	}
}

// A short value first seen in a Secret, then declared, is matched as a
// declared value: hidden however short when it shows later.
func TestKubeSecretValueDeclaredLater(t *testing.T) {
	for _, key := range []string{"port", "pin"} {
		w := strictKubeWorld(t, nil)
		v := "7Q4z"
		up := w.serve(true, jsonHandler(`{"kind":"Secret","apiVersion":"v1","data":{"`+key+`":"`+base64.StdEncoding.EncodeToString([]byte(v))+`"}}`))
		w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/a"), nil)
		w.store.Register(v, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"})
		up2 := w.serve(true, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			io.WriteString(rw, "line with "+v+" inside\n")
		})
		if _, got, _ := w.get(endpoint("https", "k8s.test", up2, "/log"), nil); strings.Contains(got, v) {
			t.Errorf("%s: a declared value shows: %s", key, got)
		}
	}
}

// A SecretList of a thousand Secrets is redacted in well under two seconds:
// the engine's inner pass scans all values at once, and only those that
// can hold an inner finding.
func TestKubeSecretListTime(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	var items []string
	for i := 0; i < secretListN; i++ {
		items = append(items, `{"metadata":{"name":"s`+strconv.Itoa(i)+`","namespace":"default"},"data":{"username":"`+
			base64.StdEncoding.EncodeToString([]byte("postgres"))+`","password":"`+base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(20, uint64(1000+i))))+
			`","token":"`+base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(40, uint64(900000+i))))+
			`","url":"`+base64.StdEncoding.EncodeToString([]byte("postgres://app:"+testkit.Entropy(16, uint64(i))+"@db:5432/app"))+`"},"type":"Opaque"}`)
	}
	body := `{"kind":"SecretList","apiVersion":"v1","items":[` + strings.Join(items, ",") + `]}`
	w := strictKubeWorld(t, nil)
	w.client.Timeout = 2 * time.Minute
	up := w.serve(true, jsonHandler(body))
	start := testkit.Spent()
	if _, _, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/secrets"), nil); err != nil {
		t.Fatal(err)
	}
	if d := testkit.Spent() - start; d > 2*time.Second {
		t.Errorf("a SecretList of 1000 took %v", d)
	} else {
		t.Logf("a SecretList of 1000 took %v", d)
	}
}

var secretListN = 1000

// The inner pass changes nothing about a value it finds whole: a personal
// value (an email, an IBAN) keeps the Secret path's type, so it goes back
// to its own approved host; under a key that names no secret, a hostname
// or an email stays Unmatched, an ordinary word in later requests.
func TestKubeInnerPassLeavesWholeValues(t *testing.T) {
	for _, c := range []struct{ key, val string }{{"iban", "DE89370400440532013000"}, {"smtp-user", "admin@corp.example"}} {
		w := strictKubeWorld(t, nil)
		up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				io.WriteString(rw, `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"`+c.key+`":"`+base64.StdEncoding.EncodeToString([]byte(c.val))+`"}}`)
				return
			}
			b, _ := io.ReadAll(r.Body)
			rw.Write(b)
		})
		_, got, _ := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
		w.store.Queue(store.Approval{Host: "k8s.test", Position: "body-base64"})
		for i := len(w.store.Pending()) - 1; i >= 0; i-- {
			w.store.Decide(i, true)
		}
		resp, _, err := w.do(http.MethodPut, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), map[string]string{"Content-Type": "application/json"}, got)
		if err != nil || resp.StatusCode != 200 {
			t.Errorf("%s: put back to its own host: %v %v", c.key, resp, err)
			continue
		}
		if _, sent := up.last(t); !strings.Contains(sent, base64.StdEncoding.EncodeToString([]byte(c.val))) {
			t.Errorf("%s: not put back: %s", c.key, sent)
		}
	}
	w := strictKubeWorld(t, nil)
	up := w.serve(true, jsonHandler(`{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db"},"data":{"host":"`+
		base64.StdEncoding.EncodeToString([]byte("db.default.svc.cluster.local"))+`","username":"`+base64.StdEncoding.EncodeToString([]byte("admin@corp.example"))+`"}}`))
	w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
	for _, e := range w.store.Entries() {
		if (e.Value == "db.default.svc.cluster.local" || e.Value == "admin@corp.example") && !e.Unmatched {
			t.Errorf("%q under a key that names no secret was made matched", e.Value)
		}
	}
	resp, _, err := w.do(http.MethodPost, endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/pods"), map[string]string{"Content-Type": "application/json"},
		`{"kind":"Pod","spec":{"containers":[{"env":[{"name":"H","value":"db.default.svc.cluster.local"},{"name":"U","value":"admin@corp.example"}]}]}}`)
	if err != nil || resp.StatusCode != 200 {
		t.Errorf("a later request with the plain words: %v %v", resp, err)
	}
}

// A Secret nested deeper than the JSON tree reads is cut off, never passed
// and never redacted without end.
func TestKubeSecretTooDeep(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte("letmein-2024"))
	inner := `{"kind":"Secret","data":{"password":"` + weak + `"}}`
	for _, depth := range []int{520, 600} {
		for _, kind := range []string{"object", "array"} {
			for _, path := range []string{"/api/v1/secrets", "/api/v1/secrets?watch=1"} {
				body := strings.Repeat(`{"a":`, depth) + inner + strings.Repeat(`}`, depth) + "\n"
				if kind == "array" {
					body = strings.Repeat(`[`, depth) + inner + strings.Repeat(`]`, depth) + "\n"
				}
				w := strictKubeWorld(t, nil)
				w.client.Timeout = 2 * time.Minute
				up := w.serve(true, jsonHandler(body))
				done := make(chan string, 1)
				go func() {
					_, got, _ := w.get(endpoint("https", "k8s.test", up, path), nil)
					done <- got
				}()
				select {
				case got := <-done:
					if strings.Contains(got, weak) {
						t.Errorf("depth %d %s %s: the Secret passed", depth, kind, path)
					}
				case <-time.After(time.Minute):
					t.Fatalf("depth %d %s %s: no end", depth, kind, path)
				}
			}
		}
	}
}
