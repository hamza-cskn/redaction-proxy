package egress

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/gateway"
	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

var kubePolicy = gateway.PolicyConfig{Allow: []string{"*.test:*"}}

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
// it is in a SecretList, a List, a Table's rows and a helm release.
func TestKubeSecretResponse(t *testing.T) {
	weak := "letmein-2024"
	weakB64 := base64.StdEncoding.EncodeToString([]byte(weak))
	applied := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"stringData":{"conn":"plain-conn-2024"}}` + "\n"
	secret := `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db","annotations":{"kubectl.kubernetes.io/last-applied-configuration":` +
		strconv.Quote(applied) + `}},"type":"Opaque","data":{"conn":"` + weakB64 + `"}}`
	helmPW := testkit.Entropy(20, 71)
	inner, outer := helmRelease(t, helmPW)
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
		{"helm release", `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"sh.helm.release.v1.web.v1"},"type":"helm.sh/release.v1","data":{"release":"` + outer + `"}}`,
			[]string{helmPW, inner, outer}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _ := strictWorld(t, kubePolicy)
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
	w, _ := strictWorld(t, kubePolicy)
	up := w.serve(true, jsonHandler(`{"kind":"Secret","apiVersion":"v1","data":{"conn":"`+weak+`"}`))
	_, got, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), nil)
	if err == nil && strings.Contains(got, weak) {
		t.Errorf("a Secret that isn't valid JSON passed: %s", got)
	}
}
