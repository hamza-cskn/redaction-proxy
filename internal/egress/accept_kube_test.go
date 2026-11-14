package egress

import (
	"io"
	"net/http"
	"testing"
)

// kubectl describe asks for protobuf, with JSON as the fallback. Protobuf
// is binary: a response in it would pass with only the known-value scan, a
// secret's data and a pod's environment unredacted. The proxy asks for
// what it can scan; a client that takes nothing else keeps its request.
func TestKubeProtobufAccept(t *testing.T) {
	for _, tc := range []struct{ sent, want string }{
		{"application/vnd.kubernetes.protobuf,application/json", "application/json"},
		{"application/vnd.kubernetes.protobuf;stream=watch, application/json;stream=watch", "application/json;stream=watch"},
		{"application/json;as=Table;v=v1;g=meta.k8s.io,application/json", "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"},
		{"application/vnd.kubernetes.protobuf", "application/vnd.kubernetes.protobuf"},
	} {
		w := newWorld(t, allowAll, nil)
		up := w.serve(true, func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			io.WriteString(rw, `{"kind":"Status"}`)
		})
		resp, _, err := w.get(endpoint("https", "k8s.test", up, "/api/v1/namespaces/default/secrets/db"), map[string]string{"Accept": tc.sent})
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%q: %v %v", tc.sent, resp, err)
		}
		if r, _ := up.last(t); r.Header.Get("Accept") != tc.want {
			t.Errorf("sent %q, upstream got %q, want %q", tc.sent, r.Header.Get("Accept"), tc.want)
		}
	}
}
