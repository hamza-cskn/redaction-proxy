package egress

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"unicode/utf8"

	"redactproxy/internal/standin"
)

// Kubernetes protobuf requests. kubectl's typed commands (create secret,
// create configmap) send the object as application/vnd.kubernetes.protobuf:
// a binary body, where a marker can't be put back. A Secret is read here,
// the few fields kubectl writes, and sent on as JSON, where its data is
// base64 and a marker in it resolves as in any Secret applied as JSON
// (deRedactB64). Anything else with a marker in it is refused.

const kubeProtobufType = "application/vnd.kubernetes.protobuf"

// kubeProtoMagic starts every Kubernetes protobuf body.
var kubeProtoMagic = []byte("k8s\x00")

var errKubeProto = errors.New("egress: a Kubernetes protobuf body this proxy doesn't read")

// kubeProtobuf turns a Kubernetes protobuf request body that holds a
// registered marker into JSON, on out's headers too, if it is a v1 Secret
// of the fields read here; any other such body is refused. A body with no
// marker, or of another type, comes back as it is.
func (h *handler) kubeProtobuf(out *http.Request, body []byte) ([]byte, *blocked) {
	if mt, _, _ := mime.ParseMediaType(out.Header.Get("Content-Type")); mt != kubeProtobufType {
		return body, nil
	}
	held := h.holdsStandin(body) // put back as a marker is (standinMarkers)
	for _, m := range standin.FindAll(h.e.cfg.Store, string(body)) {
		held = held || h.e.cfg.Store.Registered(m.ID)
	}
	if !held {
		return body, nil
	}
	js, err := kubeProtoSecretJSON(body)
	if err != nil {
		return nil, &blocked{reason: "a marker in a Kubernetes protobuf body can't be put back, except in a Secret as kubectl create secret writes it; " +
			"send the object as JSON or YAML (kubectl create ... --dry-run=client -o yaml | kubectl apply -f -)"}
	}
	out.Header.Set("Content-Type", "application/json")
	jsonOnly(out.Header) // the answer is swept for what was put back: not in protobuf
	return js, nil
}

// kubeSecret is a v1 Secret, the fields kubeProtoSecretJSON reads.
type kubeSecret struct {
	Kind       string            `json:"kind"`
	APIVersion string            `json:"apiVersion"`
	Metadata   kubeMeta          `json:"metadata"`
	Immutable  *bool             `json:"immutable,omitempty"`
	Data       map[string][]byte `json:"data,omitempty"`
	StringData map[string]string `json:"stringData,omitempty"`
	Type       string            `json:"type,omitempty"`
}

type kubeMeta struct {
	Name         string            `json:"name,omitempty"`
	GenerateName string            `json:"generateName,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// kubeProtoSecretJSON returns the v1 Secret in body, a Kubernetes protobuf
// envelope, as JSON. A body that is no v1 Secret, or holds a field that
// isn't read here and isn't empty, is an error: nothing is dropped.
func kubeProtoSecretJSON(body []byte) ([]byte, error) {
	if !bytes.HasPrefix(body, kubeProtoMagic) {
		return nil, errKubeProto
	}
	s := kubeSecret{}
	var raw []byte
	// runtime.Unknown: 1 TypeMeta{1 apiVersion, 2 kind}, 2 raw,
	// 3 contentEncoding, 4 contentType.
	err := protoFields(body[len(kubeProtoMagic):], func(n int, v uint64, b []byte) error {
		switch n {
		case 1:
			return protoFields(b, func(n int, _ uint64, b []byte) error {
				switch n {
				case 1:
					s.APIVersion = string(b)
				case 2:
					s.Kind = string(b)
				default:
					return errKubeProto
				}
				return nil
			})
		case 2:
			raw = b
		case 3, 4:
			return protoEmpty(v, b)
		default:
			return errKubeProto
		}
		return nil
	})
	if err != nil || s.APIVersion != "v1" || s.Kind != "Secret" {
		return nil, errKubeProto
	}
	// v1.Secret: 1 metadata, 2 data, 3 type, 4 stringData, 5 immutable.
	err = protoFields(raw, func(n int, v uint64, b []byte) error {
		switch n {
		case 1:
			return kubeProtoMeta(b, &s.Metadata)
		case 2:
			k, val, err := protoEntry(b)
			if s.Data == nil {
				s.Data = map[string][]byte{}
			}
			s.Data[k] = val
			return err
		case 3:
			s.Type = string(b)
		case 4:
			k, val, err := protoEntry(b)
			if s.StringData == nil {
				s.StringData = map[string]string{}
			}
			s.StringData[k] = string(val)
			return err
		case 5:
			if b != nil || v > 1 {
				return errKubeProto
			}
			t := v == 1
			s.Immutable = &t
		default:
			return errKubeProto
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// JSON has no way to say a string that isn't UTF-8.
	for _, str := range []string{s.Type, s.Metadata.Name, s.Metadata.GenerateName, s.Metadata.Namespace} {
		if !utf8.ValidString(str) {
			return nil, errKubeProto
		}
	}
	for _, m := range []map[string]string{s.StringData, s.Metadata.Labels, s.Metadata.Annotations} {
		for k, v := range m {
			if !utf8.ValidString(k) || !utf8.ValidString(v) {
				return nil, errKubeProto
			}
		}
	}
	for k := range s.Data {
		if !utf8.ValidString(k) {
			return nil, errKubeProto
		}
	}
	return json.Marshal(s)
}

// kubeProtoMeta reads an ObjectMeta: 1 name, 2 generateName, 3 namespace,
// 11 labels, 12 annotations. What a client leaves empty on a create
// (selfLink, uid, resourceVersion, generation, creationTimestamp) is
// accepted empty; anything else is an error.
func kubeProtoMeta(b []byte, m *kubeMeta) error {
	return protoFields(b, func(n int, v uint64, b []byte) error {
		switch n {
		case 1:
			m.Name = string(b)
		case 2:
			m.GenerateName = string(b)
		case 3:
			m.Namespace = string(b)
		case 11, 12:
			k, val, err := protoEntry(b)
			dst := &m.Labels
			if n == 12 {
				dst = &m.Annotations
			}
			if *dst == nil {
				*dst = map[string]string{}
			}
			(*dst)[k] = string(val)
			return err
		case 4, 5, 6, 7, 8:
			return protoEmpty(v, b)
		default:
			return errKubeProto
		}
		return nil
	})
}

// protoEmpty is an error unless a field's value is zero or empty.
func protoEmpty(v uint64, b []byte) error {
	if v != 0 || len(b) != 0 {
		return errKubeProto
	}
	return nil
}

// protoEntry reads a map's entry: 1 key, 2 value.
func protoEntry(b []byte) (key string, val []byte, err error) {
	val = []byte{}
	err = protoFields(b, func(n int, _ uint64, b []byte) error {
		switch {
		case n == 1 && b != nil:
			key = string(b)
		case n == 2 && b != nil:
			val = b
		default:
			return errKubeProto
		}
		return nil
	})
	return key, val, err
}

// protoFields calls f for each field of the protobuf message b with the
// field's number and its value: v for a varint (b is nil), b, never nil,
// for a length-delimited field. Any other wire type is an error, as is a
// message that doesn't end where a field does.
func protoFields(b []byte, f func(n int, v uint64, b []byte) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > 1<<29-1 {
			return errKubeProto
		}
		b = b[n:]
		v, n := binary.Uvarint(b)
		if n <= 0 {
			return errKubeProto
		}
		b = b[n:]
		var err error
		switch tag & 7 {
		case 0:
			err = f(int(tag>>3), v, nil)
		case 2:
			if v > uint64(len(b)) {
				return errKubeProto
			}
			err = f(int(tag>>3), 0, b[:v:v])
			b = b[v:]
		default:
			return errKubeProto
		}
		if err != nil {
			return err
		}
	}
	return nil
}
