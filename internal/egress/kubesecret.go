package egress

import (
	"encoding/base64"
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
// Helm's releases are left as they are: helm must read them back.

// kubeSecretRE finds a Kubernetes Secret, or a list that can hold one, as
// the API server returns it in JSON.
var kubeSecretRE = regexp.MustCompile(`"kind"\s*:\s*"(?:Secret|SecretList|List)"`)

const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// redactKubeSecrets redacts the Secrets in body, a JSON response, and
// returns it encoded again; a body that holds none, or isn't JSON, comes
// back as it is.
func (h *handler) redactKubeSecrets(body []byte, o store.Origin) ([]byte, error) {
	if !kubeSecretRE.Match(body) {
		return body, nil
	}
	v, err := jsontree.Parse(body)
	if err != nil {
		return body, nil
	}
	obj, ok := v.(jsontree.Object)
	if !ok {
		return body, nil
	}
	switch kind := obj.String("kind"); kind {
	case "Secret":
		if obj, err = h.secretObject(obj, o); err != nil {
			return nil, err
		}
	case "SecretList", "List":
		items, _ := obj.Get("items")
		arr, ok := items.(jsontree.Array)
		if !ok {
			return body, nil
		}
		out := make(jsontree.Array, len(arr))
		secrets := 0
		for i, it := range arr {
			out[i] = it
			item, ok := it.(jsontree.Object)
			// A SecretList's items carry no kind; a List's say what they are.
			if !ok || (kind == "List" && item.String("kind") != "Secret") {
				continue
			}
			if out[i], err = h.secretObject(item, o); err != nil {
				return nil, err
			}
			secrets++
		}
		if secrets == 0 {
			return body, nil
		}
		obj = obj.With("items", out)
	default:
		return body, nil
	}
	return jsontree.Encode(obj)
}

// secretObject redacts one Secret's data and its last applied configuration.
func (h *handler) secretObject(obj jsontree.Object, o store.Origin) (jsontree.Object, error) {
	if obj.String("type") == "helm.sh/release.v1" {
		return obj, nil
	}
	var err error
	if d := obj.Object("data"); d != nil {
		if d, err = h.secretValues(d, true, o); err != nil {
			return nil, err
		}
		obj = obj.With("data", d)
	}
	md := obj.Object("metadata")
	ann := md.Object("annotations")
	if s := ann.String(lastApplied); s != "" {
		if s, err = h.lastApplied(s, o); err != nil {
			return nil, err
		}
		obj = obj.With("metadata", md.With("annotations", ann.With(lastApplied, s)))
	}
	return obj, nil
}

// secretValues replaces every string value of m by its marker. Where the
// value is base64 (data), the store holds the decoded value and the
// marker goes in base64 too, so a client still decodes it and the proxy
// puts the real value back in base64 (deRedact); a value that decodes to
// binary, which the store can't hold as text, becomes its marker as is.
// Where the value is plain (stringData), it becomes its marker.
func (h *handler) secretValues(m jsontree.Object, b64 bool, o store.Origin) (jsontree.Object, error) {
	out := make(jsontree.Object, len(m))
	for i, mem := range m {
		out[i] = mem
		s, ok := mem.Value.(string)
		if !ok || s == "" {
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
	for _, k := range []string{"data", "stringData"} {
		if m := obj.Object(k); m != nil {
			if m, err = h.secretValues(m, k == "data", o); err != nil {
				return "", err
			}
			obj = obj.With(k, m)
		}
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
