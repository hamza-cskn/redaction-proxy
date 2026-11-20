package egress

import (
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Kubernetes Secrets. A Secret's data never reaches the sandbox, however
// plain the value, and the object stays one a client can read: each data
// value becomes base64 of a marker, so a typed client (kubectl describe, a
// controller) still decodes it, and the last configuration kubectl applied,
// kept in an annotation, stays JSON with its data and stringData redacted.
// Helm's releases are Secrets too: their data becomes one marker, so helm
// in the sandbox can't read a release back.

// kubeSecretRE finds a Kubernetes Secret, or a list of them, as the API
// server writes it in JSON, or inside a JSON string (the last applied
// configuration of an object that carries only metadata).
var kubeSecretRE = regexp.MustCompile(`\\?"kind\\?"\s*:\s*\\?"Secret(?:List)?\\?"`)

// kubeYAMLSecretRE finds a Kubernetes Secret, or a list of them, in YAML,
// as the API server writes it when asked: it isn't redacted by structure,
// so a YAML body that holds one is cut off.
var kubeYAMLSecretRE = regexp.MustCompile(`(?m)^[ \t-]*kind:[ \t]*["']?Secret(?:List)?["']?[ \t]*(?:#.*)?\r?$`)

var errKubeSecretYAML = errors.New("egress: a Kubernetes Secret in YAML")

const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

var errKubeSecret = errors.New("egress: a Kubernetes Secret that can't be read as JSON")

// redactKubeSecrets redacts the Secrets in body, a JSON response or watch
// event, and returns it encoded again; a body that holds none comes back as
// it is. A body that names a Secret but isn't JSON is an error when json
// says it should be; otherwise (a log line) it comes back as it is.
func (h *handler) redactKubeSecrets(body []byte, json bool, o store.Origin) ([]byte, error) {
	if !kubeSecretRE.Match(body) {
		return body, nil
	}
	v, err := jsontree.Parse(body)
	if err != nil {
		if json {
			return nil, errKubeSecret
		}
		return body, nil
	}
	v, changed, err := h.kubeValue(v, o)
	if err != nil || !changed {
		return body, err
	}
	return jsontree.Encode(v)
}

// kubeValue redacts every Secret in v, wherever it sits: alone, in a
// SecretList (whose items carry no kind), a List, a Table's rows, a watch
// event. It reports whether it changed anything.
func (h *handler) kubeValue(v any, o store.Origin) (any, bool, error) {
	switch v := v.(type) {
	case jsontree.Object:
		switch v.String("kind") {
		case "Secret":
			out, err := h.secretObject(v, o)
			return out, err == nil, err
		case "SecretList":
			if items, ok := v.Get("items"); ok {
				if arr, ok := items.(jsontree.Array); ok {
					out := make(jsontree.Array, len(arr))
					for i, it := range arr {
						out[i] = it
						if item, ok := it.(jsontree.Object); ok {
							s, err := h.secretObject(item, o)
							if err != nil {
								return nil, false, err
							}
							out[i] = s
						}
					}
					return v.With("items", out), true, nil
				}
			}
		}
		// An object that carries only a Secret's metadata (a Table row of
		// kubectl get secrets) still holds its data in the last applied
		// configuration.
		applied := false
		if md := v.Object("metadata"); md != nil {
			if ann := md.Object("annotations"); kubeSecretRE.MatchString(ann.String(lastApplied)) {
				s, err := h.lastApplied(ann.String(lastApplied), o)
				if err != nil {
					return nil, false, err
				}
				v, applied = v.With("metadata", md.With("annotations", ann.With(lastApplied, s))), true
			}
		}
		var out jsontree.Object
		for i, m := range v {
			if applied && m.Key == "metadata" {
				continue // done above
			}
			nv, c, err := h.kubeValue(m.Value, o)
			if err != nil {
				return nil, false, err
			}
			if c {
				if out == nil {
					out = append(jsontree.Object(nil), v...)
				}
				out[i] = jsontree.Member{Key: m.Key, Value: nv}
			}
		}
		if out == nil {
			return v, applied, nil
		}
		return out, true, nil
	case jsontree.Array:
		var out jsontree.Array
		for i, it := range v {
			nv, c, err := h.kubeValue(it, o)
			if err != nil {
				return nil, false, err
			}
			if c {
				if out == nil {
					out = append(jsontree.Array(nil), v...)
				}
				out[i] = nv
			}
		}
		if out == nil {
			return v, false, nil
		}
		return out, true, nil
	}
	return v, false, nil
}

// secretObject redacts one Secret's data, stringData and last applied
// configuration.
func (h *handler) secretObject(obj jsontree.Object, o store.Origin) (jsontree.Object, error) {
	for _, k := range []string{"data", "stringData"} {
		v, ok := obj.Get(k)
		if !ok || v == nil {
			continue
		}
		m, ok := v.(jsontree.Object)
		if !ok {
			s, err := h.kubeWhole(v, o)
			if err != nil {
				return nil, err
			}
			obj = obj.With(k, s)
			continue
		}
		m, err := h.secretValues(m, k == "data", o)
		if err != nil {
			return nil, err
		}
		obj = obj.With(k, m)
	}
	md := obj.Object("metadata")
	ann := md.Object("annotations")
	if s := ann.String(lastApplied); s != "" {
		s, err := h.lastApplied(s, o)
		if err != nil {
			return nil, err
		}
		obj = obj.With("metadata", md.With("annotations", ann.With(lastApplied, s)))
	}
	return obj, nil
}

// secretValues replaces every value of m by its marker. Where the value is
// base64 (data), the store holds the decoded value and the marker goes in
// base64 too, so a client still decodes it and the proxy puts the real
// value back in base64 (deRedactB64); a value that decodes to binary, which
// the store can't hold as text, becomes its marker as is. Where the value
// is plain (stringData), it becomes its marker. A value that isn't a
// string becomes the marker of its JSON.
func (h *handler) secretValues(m jsontree.Object, b64 bool, o store.Origin) (jsontree.Object, error) {
	out := make(jsontree.Object, len(m))
	for i, mem := range m {
		out[i] = mem
		s, ok := mem.Value.(string)
		if !ok {
			if mem.Value == nil {
				continue
			}
			v, err := h.kubeWhole(mem.Value, o)
			if err != nil {
				return nil, err
			}
			out[i] = jsontree.Member{Key: mem.Key, Value: v}
			continue
		}
		if s == "" {
			continue
		}
		value, encode := s, false
		if b64 {
			if dec, err := base64.StdEncoding.DecodeString(s); err == nil && len(dec) > 0 && utf8.Valid(dec) {
				value, encode = string(dec), true
			}
		}
		res, err := h.e.cfg.Engine.RedactAs(value, marker.Token, "kube-secret", o)
		if err != nil {
			return nil, err
		}
		v := res.Text
		if encode {
			v = base64.StdEncoding.EncodeToString([]byte(v))
		}
		out[i] = jsontree.Member{Key: mem.Key, Value: v}
	}
	return out, nil
}

// kubeWhole redacts a value that isn't a string as one secret: the marker
// of its JSON.
func (h *handler) kubeWhole(v any, o store.Origin) (string, error) {
	enc, err := jsontree.Encode(v)
	if err != nil {
		return "", err
	}
	res, err := h.e.cfg.Engine.RedactAs(string(enc), marker.Token, "kube-secret", o)
	return res.Text, err
}

// lastApplied redacts the data and stringData of the configuration kubectl
// applied, and keeps it JSON, so kubectl can still merge against it. One
// that isn't a JSON object is redacted whole.
func (h *handler) lastApplied(s string, o store.Origin) (string, error) {
	v, err := jsontree.Parse([]byte(s))
	obj, ok := v.(jsontree.Object)
	if err != nil || !ok {
		res, err := h.e.cfg.Engine.RedactAs(s, marker.Token, "kube-secret", o)
		return res.Text, err
	}
	if obj, err = h.secretObject(obj, o); err != nil {
		return "", err
	}
	enc, err := jsontree.Encode(obj)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(s, "\n") {
		enc = append(enc, '\n')
	}
	return string(enc), nil
}
