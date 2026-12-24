package egress

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Helm's releases. Helm keeps each release in a Secret of its own type,
// whose one value is base64 of the gzipped JSON of the release: the chart,
// the values it was installed with and the manifest it rendered. On the
// way to the sandbox that JSON is redacted as any JSON answer is, a Secret
// in its manifest as a Secret, and packed again, so helm in the sandbox
// reads the release (helm get values, helm get manifest, helm upgrade) and
// sees markers. Helm writes back what it read (an upgrade marks the
// release before it superseded), so a release on its way to the API server
// is opened too and its markers replaced by their values (helmWrite): the
// record on the cluster keeps the real values, and a release whose markers
// can't all be put back isn't written.

const (
	helmReleaseType = "helm.sh/release.v1"
	// helmReleaseLimit bounds a release unpacked; a larger one stays one
	// marker.
	helmReleaseLimit = 32 << 20
)

// helmSecret reports whether obj, a Secret, says it holds a helm release.
func helmSecret(obj jsontree.Object) bool {
	for _, m := range obj {
		if s, ok := m.Value.(string); ok && m.Key == "type" && s == helmReleaseType {
			return true
		}
	}
	return false
}

// helmRelease redacts value, a release as helm encodes it, inside, and
// returns it encoded again; a release nothing was found in comes back as
// it is. It reports false for what isn't a release it can read, which is
// then hidden whole like any Secret's value.
func (h *handler) helmRelease(value string, o store.Origin) (string, bool, error) {
	raw, zipped, ok := helmUnpack(value)
	if !ok {
		return "", false, nil
	}
	doc, err := jsontree.Parse(raw)
	rel, isObj := doc.(jsontree.Object)
	if err != nil || !isObj {
		return "", false, nil
	}
	before, err := jsontree.Encode(rel)
	if err != nil {
		return "", false, nil
	}
	// A Secret in a manifest by its structure, and the chart's files as
	// the text they are, whatever their size.
	manifest := func(v any) (any, bool, error) {
		s, ok := v.(string)
		if !ok {
			return v, false, nil
		}
		r, err := h.helmManifest(s, o)
		return r, r != s, err
	}
	if rel, _, err = eachMember(rel, "manifest", manifest); err != nil {
		return "", false, err
	}
	rel, _, err = eachMember(rel, "hooks", func(v any) (any, bool, error) {
		return eachItem(v, func(hook jsontree.Object) (jsontree.Object, bool, error) {
			return eachMember(hook, "manifest", manifest)
		})
	})
	if err != nil {
		return "", false, err
	}
	rel, err = helmChartData(rel, func(v any) (any, bool, error) {
		s, _ := v.(string)
		dec, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(dec) == 0 || !utf8.Valid(dec) || bytes.IndexByte(dec, 0) >= 0 {
			return v, false, nil
		}
		res, err := h.engine().RedactEncoded(string(dec), detect.ProfileDefault, o)
		if err != nil || res.Text == string(dec) {
			return v, false, err
		}
		return base64.StdEncoding.EncodeToString([]byte(res.Text)), true, nil
	})
	if err != nil {
		return "", false, err
	}
	enc, err := jsontree.Encode(rel)
	if err != nil {
		return "", false, nil
	}
	res, err := h.engine().RedactEncoded(string(enc), detect.ProfileDefault, o)
	if err != nil {
		return "", false, err
	}
	if res.Text == string(before) {
		return value, true, nil
	}
	// Helm reads a chart's files as base64: one that became a marker (a
	// binary file that holds a known value) is the marker in base64, after
	// a NUL that tells it from a file whose text is the marker (helmWrite).
	doc, err = jsontree.Parse([]byte(res.Text))
	if rel, ok = doc.(jsontree.Object); err != nil || !ok {
		return "", false, nil
	}
	rel, err = helmChartData(rel, func(v any) (any, bool, error) {
		s, ok := v.(string)
		if _, err := base64.StdEncoding.DecodeString(s); !ok || err == nil {
			return v, false, nil
		}
		return base64.StdEncoding.EncodeToString([]byte("\x00" + s)), true, nil
	})
	if err != nil {
		return "", false, err
	}
	if enc, err = jsontree.Encode(rel); err != nil {
		return "", false, nil
	}
	return helmPack(enc, zipped), true, nil
}

// eachItem replaces every object in v, an array, by f's result.
func eachItem(v any, f func(jsontree.Object) (jsontree.Object, bool, error)) (any, bool, error) {
	arr, ok := v.(jsontree.Array)
	if !ok {
		return v, false, nil
	}
	out, changed := make(jsontree.Array, len(arr)), false
	for i, it := range arr {
		out[i] = it
		if obj, ok := it.(jsontree.Object); ok {
			nv, c, err := f(obj)
			if err != nil {
				return nil, false, err
			}
			out[i], changed = nv, changed || c
		}
	}
	return out, changed, nil
}

// helmChartData replaces what a release holds of its chart in base64: the
// data of each template and file, and the values' schema.
func helmChartData(rel jsontree.Object, f func(any) (any, bool, error)) (jsontree.Object, error) {
	rel, _, err := eachMember(rel, "chart", func(v any) (any, bool, error) {
		chart, ok := v.(jsontree.Object)
		if !ok {
			return v, false, nil
		}
		changed := false
		for _, k := range []string{"templates", "files"} {
			var c bool
			var err error
			chart, c, err = eachMember(chart, k, func(v any) (any, bool, error) {
				return eachItem(v, func(file jsontree.Object) (jsontree.Object, bool, error) { return eachMember(file, "data", f) })
			})
			if err != nil {
				return nil, false, err
			}
			changed = changed || c
		}
		chart, c, err := eachMember(chart, "schema", f)
		return chart, changed || c, err
	})
	return rel, err
}

// yamlDocRE finds the lines that part the documents of a YAML stream.
var yamlDocRE = regexp.MustCompile(`(?m)^---(?:[ \t][^\n]*)?$`)

// helmManifest redacts the Secrets in s, the manifest helm rendered: YAML
// documents, each a Kubernetes object.
func (h *handler) helmManifest(s string, o store.Origin) (string, error) {
	if !kubeIndicated([]byte(s), true) {
		return s, nil
	}
	var b strings.Builder
	last := 0
	for _, cut := range append(yamlDocRE.FindAllStringIndex(s, -1), []int{len(s), len(s)}) {
		doc := s[last:cut[0]]
		if kubeIndicated([]byte(doc), true) {
			var err error
			if doc, err = h.helmSecretDoc(doc, o); err != nil {
				return "", err
			}
		}
		b.WriteString(doc)
		b.WriteString(s[cut[0]:cut[1]])
		last = cut[1]
	}
	return b.String(), nil
}

var (
	// yamlSecretDataRE is the line that opens a Secret's data or stringData, and
	// what follows the key on it.
	yamlSecretDataRE = regexp.MustCompile(`^["']?(data|stringData)["']?:[ \t]*(.*?)[ \t\r]*\n?$`)
	// yamlEntryRE is a line "key: value" of a block mapping, without its
	// indentation.
	yamlEntryRE = regexp.MustCompile(`^("(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_./][^:\n]*?):(?:[ \t]+(.*?))?[ \t\r]*\n?$`)
	yamlKindRE  = regexp.MustCompile(`^["']?kind["']?[ \t]*:`)
	// yamlBlockRE is the header of a block scalar.
	yamlBlockRE   = regexp.MustCompile(`^[|>][+\-0-9]{0,2}(?:[ \t]+#.*)?$`)
	yamlDoubleRE  = regexp.MustCompile(`^("(?:[^"\\]|\\.)*")(?:[ \t]+#.*)?$`)
	yamlSingleRE  = regexp.MustCompile(`^'((?:[^']|'')*)'(?:[ \t]+#.*)?$`)
	yamlCommentRE = regexp.MustCompile(`(?:^|[ \t]+)#.*$`)
)

// helmSecretDoc hides the data of doc, one YAML document that names a
// Secret, as a Secret's data is hidden in JSON: every value of its data
// and stringData becomes a marker, in base64 where the value was, and the
// rest of the document stays, so helm still reads the object. YAML isn't
// parsed here: the document is read by its lines, as helm's templates
// write a Secret (a block mapping at the left margin, one key a line), and
// one that reads differently, or that names a Secret further in, becomes a
// comment that holds one marker for all of it.
func (h *handler) helmSecretDoc(doc string, o store.Origin) (string, error) {
	whole := func() (string, error) {
		// "#" and the marker, which stands for the document from the end
		// of that line on: put back, the document follows a comment.
		lead, trail, body := "", "", doc
		if strings.HasPrefix(body, "\n") {
			lead, body = "\n", body[1:]
		}
		if strings.HasSuffix(body, "\n") {
			trail, body = "\n", body[:len(body)-1]
		}
		res, err := h.e.cfg.Engine.RedactAs("\n"+body, marker.Token, "kube-secret", o)
		if err != nil {
			return "", err
		}
		return lead + "#" + res.Text + trail, nil
	}
	lines := strings.SplitAfter(doc, "\n")
	blank := func(l string) bool {
		t := strings.TrimSpace(l)
		return t == "" || t[0] == '#'
	}
	indentOf := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	var b, rest strings.Builder // rest: the document without its own kind and data
	for i := 0; i < len(lines); {
		m := yamlSecretDataRE.FindStringSubmatch(lines[i])
		if m == nil {
			if !yamlKindRE.MatchString(lines[i]) {
				rest.WriteString(lines[i])
			}
			b.WriteString(lines[i])
			i++
			continue
		}
		b.WriteString(lines[i])
		i++
		switch v := yamlCommentRE.ReplaceAllString(m[2], ""); v {
		case "":
		case "{}", "null", "~":
			continue
		default:
			return whole() // a flow mapping
		}
		indent := -1
		for i < len(lines) {
			l := lines[i]
			if blank(l) {
				b.WriteString(l)
				i++
				continue
			}
			ind := indentOf(l)
			if ind == 0 {
				break
			}
			if indent < 0 {
				indent = ind
			}
			e := yamlEntryRE.FindStringSubmatch(l[ind:])
			if ind != indent || e == nil {
				return whole()
			}
			// The lines the value goes on over: deeper ones, and blank
			// ones between them.
			j := i + 1
			for j < len(lines) && (strings.TrimSpace(lines[j]) == "" || indentOf(lines[j]) > indent) {
				j++
			}
			for j > i+1 && strings.TrimSpace(lines[j-1]) == "" {
				j--
			}
			entry := strings.Join(lines[i:j], "")
			vs, ve, ok := yamlValueSpan(entry, len(l), ind+len(e[1])+1, e[2], j > i+1)
			if !ok {
				return whole()
			}
			i = j
			value := entry[vs:ve]
			if value == "" {
				b.WriteString(entry)
				continue
			}
			encode := false
			if m[1] == "data" {
				if dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(value), "")); err == nil && len(dec) > 0 && utf8.Valid(dec) {
					value, encode = string(dec), true
				}
			}
			if h.onlyMarkers(value) {
				b.WriteString(entry) // what helm rendered from a marker
				continue
			}
			key := e[1]
			if u, err := strconv.Unquote(key); err == nil {
				key = u
			}
			nv, err := h.secretValue(strings.Trim(key, "'"), value, o)
			if err != nil {
				return "", err
			}
			if encode {
				nv = base64.StdEncoding.EncodeToString([]byte(nv))
			}
			b.WriteString(entry[:vs] + nv + entry[ve:])
		}
	}
	if kubeIndicated([]byte(rest.String()), true) {
		return whole() // a Secret inside another object (a List)
	}
	return b.String(), nil
}

// yamlValueSpan returns where the value of entry stands in it: entry is
// the lines of one "key: value" of a block mapping, its first line first
// long, the key and its colon keyEnd long, with rest after them on that
// line; more says the value goes on over the lines below. The span is the
// value as it is written, without the quotes around it or the comment
// after it, so that the value put back where a marker took its place gives
// the entry as it was. A value over several lines is all of them from its
// first character on, indentation and all. It reports false for what isn't
// a scalar read here (a flow collection, an anchor, an alias, a tag).
func yamlValueSpan(entry string, first, keyEnd int, rest string, more bool) (int, int, bool) {
	end := len(strings.TrimRight(entry, "\r\n"))
	block := rest == "" || yamlBlockRE.MatchString(rest)
	if !block && strings.ContainsRune("{[&*!|>%@`", rune(rest[0])) {
		return 0, 0, false
	}
	if block {
		if !more {
			return end, end, true // nothing
		}
		return first + len(entry[first:]) - len(strings.TrimLeft(entry[first:], " ")), end, true
	}
	start := keyEnd + strings.Index(entry[keyEnd:], rest)
	if more {
		return start, end, true
	}
	if m := yamlDoubleRE.FindStringSubmatch(rest); m != nil {
		return start + 1, start + len(m[1]) - 1, true
	}
	if m := yamlSingleRE.FindStringSubmatch(rest); m != nil {
		return start + 1, start + 1 + len(m[1]), true
	}
	if rest[0] != '"' && rest[0] != '\'' {
		rest = yamlCommentRE.ReplaceAllString(rest, "")
	}
	return start, start + len(rest), true
}

// onlyMarkers reports whether s is registered markers, or stand-ins, and
// nothing else but white space.
func (h *handler) onlyMarkers(s string) bool {
	if h.e.cfg.Store == nil {
		return false
	}
	ms := standin.FindAll(h.e.cfg.Store, s)
	if len(ms) == 0 {
		return false
	}
	last := 0
	for _, m := range ms {
		if strings.TrimSpace(s[last:m.Start]) != "" || !h.e.cfg.Store.Registered(m.ID) {
			return false
		}
		last = m.End
	}
	return strings.TrimSpace(s[last:]) == ""
}

// helmUnpack returns the JSON of value, a release as helm encodes it, and
// whether it was gzipped; false for what isn't a release read here.
func helmUnpack(value string) (raw []byte, zipped, ok bool) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, false, false
	}
	if zipped = len(raw) > 3 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 0x08; zipped {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false, false
		}
		if raw, err = io.ReadAll(io.LimitReader(zr, helmReleaseLimit+1)); err != nil || len(raw) > helmReleaseLimit {
			return nil, false, false
		}
	}
	return raw, zipped, true
}

// helmPack encodes a release's JSON as helm does.
func helmPack(js []byte, zipped bool) string {
	if zipped {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.Write(js)
		zw.Close()
		js = buf.Bytes()
	}
	return base64.StdEncoding.EncodeToString(js)
}

// helmWrite puts the real values back into the helm release in body, a
// Secret on its way to a Kubernetes API server, as JSON or as protobuf
// (helm's own client); the protobuf Secret is then sent on as JSON, on
// out's headers too. A body that is no release, or a release with nothing
// to put back, comes back as it is. A value goes back unasked when it is
// the API server's own (learned from its answers, or bound to it); any
// other as a marker in a request body does, by the user's approval. A
// release that would keep a marker isn't written: the request is refused.
func (h *handler) helmWrite(out *http.Request, body []byte) ([]byte, *blocked) {
	if !h.kubeAPI() || !bytes.Contains(body, []byte(helmReleaseType)) ||
		(out.Method != http.MethodPost && out.Method != http.MethodPut && out.Method != http.MethodPatch) {
		return body, nil
	}
	js := body
	mt, _, _ := mime.ParseMediaType(out.Header.Get("Content-Type"))
	if mt == kubeProtobufType {
		var err error
		if js, err = kubeProtoSecretJSON(body); err != nil {
			return nil, &blocked{reason: "a helm release in a Kubernetes protobuf body this proxy can't read: its markers couldn't be put back"}
		}
	}
	doc, err := jsontree.Parse(js)
	secret, ok := doc.(jsontree.Object)
	if err != nil || !ok || !helmSecret(secret) {
		return body, nil
	}
	changed := false
	var blk *blocked
	secret, _, _ = eachMember(secret, "data", func(v any) (any, bool, error) {
		data, ok := v.(jsontree.Object)
		if !ok {
			return v, false, nil
		}
		return eachMember(data, "release", func(v any) (any, bool, error) {
			s, _ := v.(string)
			value, err := base64.StdEncoding.DecodeString(s)
			if err != nil || blk != nil {
				return v, false, nil
			}
			raw, zipped, ok := helmUnpack(string(value))
			if !ok {
				return v, false, nil
			}
			var back []byte
			if back, blk = h.helmPutBackRelease(raw); blk != nil || bytes.Equal(back, raw) {
				return v, false, nil
			}
			changed = true
			return base64.StdEncoding.EncodeToString([]byte(helmPack(back, zipped))), true, nil
		})
	})
	if blk != nil {
		return nil, blk
	}
	if !changed {
		return body, nil
	}
	enc, err := jsontree.Encode(secret)
	if err != nil {
		return nil, &blocked{reason: "the request could not be rewritten"}
	}
	if mt == kubeProtobufType {
		out.Header.Set("Content-Type", "application/json")
		jsonOnly(out.Header)
	}
	return enc, nil
}

// helmPutBackRelease puts the real values back into raw, a release's JSON
// as the sandbox has it: where helmRelease left markers, in base64 too. A
// release with nothing to put back comes back as it is.
func (h *handler) helmPutBackRelease(raw []byte) ([]byte, *blocked) {
	doc, err := jsontree.Parse(raw)
	rel, ok := doc.(jsontree.Object)
	if err != nil || !ok {
		return raw, nil
	}
	before, err := jsontree.Encode(rel)
	if err != nil {
		return raw, nil
	}
	// The chart's files as helmRelease read them: whole, whatever their
	// size; one that was made a marker whole comes back as it was.
	var blk *blocked
	rel, _ = helmChartData(rel, func(v any) (any, bool, error) {
		s, _ := v.(string)
		dec, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(dec) == 0 || blk != nil {
			return v, false, nil
		}
		var back string
		if dec[0] == 0 {
			if back, blk = h.helmPutBack(string(dec[1:]), escText, 0); blk != nil || back == string(dec[1:]) {
				return v, false, nil
			}
			back, blk = h.helmPutBack(back, escText, b64Depth)
			return back, blk == nil, nil
		}
		if back, blk = h.helmPutBack(string(dec), escText, b64Depth); blk != nil || back == string(dec) {
			return v, false, nil
		}
		return base64.StdEncoding.EncodeToString([]byte(back)), true, nil
	})
	if blk != nil {
		return nil, blk
	}
	// Then every string of the release, as the text it is.
	out, _ := eachString(rel, func(s string) string {
		if blk != nil {
			return s
		}
		var back string
		if back, blk = h.helmPutBack(s, escText, b64Depth); blk != nil {
			return s
		}
		return back
	})
	if blk != nil {
		return nil, blk
	}
	enc, err := jsontree.Encode(out)
	if err != nil {
		return raw, nil
	}
	// What is left would be written to the cluster as a marker: one under
	// more base64 than is read.
	left := false
	eachString(out, func(s string) string {
		left = left || b64MarkerLeft(s, helmScanDepth)
		return s
	})
	if left {
		return nil, &blocked{reason: "a helm release isn't written with a marker in it, and one under base64 couldn't be put back (or base64 goes deeper than can be checked)"}
	}
	if bytes.Equal(enc, before) {
		return raw, nil
	}
	return enc, nil
}

// helmScanDepth is how many levels of base64 a release about to be written
// is searched for a marker that wasn't put back.
const helmScanDepth = 6

var (
	b64RunRE     = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)
	jsonStringRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
)

// b64MarkerLeft reports whether text may hold a marker under base64, down
// to depth levels of it, runs of any length; and so it does when there is
// base64 of text below the last level, where it can't be told.
func b64MarkerLeft(text string, depth int) bool {
	if detect.MayHoldB64Marker(text) {
		return true
	}
	for _, run := range b64RunRE.FindAllString(text, -1) {
		run = strings.TrimRight(run, "=")
		if len(run)%4 == 1 {
			continue
		}
		dec, err := base64.RawStdEncoding.DecodeString(run)
		if err != nil || !utf8.Valid(dec) {
			continue
		}
		if depth == 0 || b64MarkerLeft(string(dec), depth-1) {
			return true
		}
	}
	return false
}

// eachString replaces every string value in v by f's result, and reports
// whether any changed.
func eachString(v any, f func(string) string) (any, bool) {
	switch v := v.(type) {
	case string:
		s := f(v)
		return s, s != v
	case jsontree.Object:
		var out jsontree.Object
		for i, m := range v {
			if nv, c := eachString(m.Value, f); c {
				if out == nil {
					out = append(jsontree.Object(nil), v...)
				}
				out[i] = jsontree.Member{Key: m.Key, Value: nv}
			}
		}
		if out != nil {
			return out, true
		}
	case jsontree.Array:
		var out jsontree.Array
		for i, it := range v {
			if nv, c := eachString(it, f); c {
				if out == nil {
					out = append(jsontree.Array(nil), v...)
				}
				out[i] = nv
			}
		}
		if out != nil {
			return out, true
		}
	}
	return v, false
}

// helmPutBack replaces the registered markers and stand-ins in text, part
// of a release, by their values, written as esc, and those under base64
// to depth levels of it. Every run is decoded, not only those that may
// hold a marker: a stand-in has no mark to look for.
func (h *handler) helmPutBack(text string, esc escaping, depth int) (string, *blocked) {
	st := h.e.cfg.Store
	// A JSON document (a last applied configuration, a chart's JSON file)
	// string by string, as it was redacted: a value goes back escaped as
	// its string needs, and the bytes around the strings stay.
	if t := strings.TrimLeft(text, " \t\r\n"); t != "" && strings.IndexByte(`{["`, t[0]) >= 0 && json.Valid([]byte(text)) {
		var blk *blocked
		out := jsonStringRE.ReplaceAllStringFunc(text, func(lit string) string {
			var s string
			if blk != nil || json.Unmarshal([]byte(lit), &s) != nil {
				return lit
			}
			var back string
			if back, blk = h.helmPutBack(s, escText, depth); blk != nil || back == s {
				return lit
			}
			enc, err := json.Marshal(back)
			if err != nil {
				blk = &blocked{reason: "the value can't be placed in this field safely"}
				return lit
			}
			return string(enc)
		})
		return out, blk
	}
	if depth > 0 {
		var b strings.Builder
		last := 0
		whole := standin.FindAll(st, text)
		for _, r := range detect.B64Runs(text) {
			inside := false
			for _, m := range whole {
				inside = inside || m.Start <= r.Start && r.End <= m.End
			}
			if inside || !utf8.Valid(r.Decoded) {
				continue // a part of a stand-in, put back whole; or no text
			}
			in, blk := h.helmPutBack(string(r.Decoded), escText, depth-1)
			if blk != nil {
				return "", blk
			}
			if in == string(r.Decoded) {
				continue
			}
			b.WriteString(text[last:r.Start])
			b.WriteString(detect.B64Like(text[r.Start:r.End]).EncodeToString([]byte(in))) // base64 needs no escaping
			last = r.End
		}
		if last > 0 {
			b.WriteString(text[last:])
			text = b.String()
		}
	}
	var b strings.Builder
	last := 0
	for _, m := range standin.FindAll(st, text) {
		if !st.Registered(m.ID) {
			continue // marker-shaped text, not a marker
		}
		e, ok := st.InScope(m.ID)
		if !ok || e.Type != m.Type {
			h.e.cfg.Log.Warn("request blocked", "reason", "marker not issued in this container", "marker_id", m.ID)
			return "", &blocked{reason: "a helm release with a marker not issued in this container"}
		}
		// The API server's own value goes back to it unasked.
		if own := e.Source == store.SourceResponse && e.Ref == h.d.Host || st.BoundHost(e.ID, h.d.Host); !own {
			v := h.rules.marker(e, h.d.Host, PosBody)
			h.logDecision("marker in request (helm release)", m.ID, e.Type, PosBody, v)
			if !v.allow {
				return "", &blocked{reason: "a helm release isn't written with a marker in it: " + v.reason, queue: v.queue, id: m.ID, pos: PosBody}
			}
		}
		val, ok := escape(h.sentAs(e, text, m.Start, m.End, esc), esc)
		if !ok {
			return "", &blocked{reason: "the value can't be placed in this field safely"}
		}
		h.resolveSwept(e)
		h.sent(e, text, m.Start, m.End)
		b.WriteString(text[last:m.Start])
		b.WriteString(val)
		last = m.End
	}
	if last == 0 {
		return text, nil
	}
	b.WriteString(text[last:])
	return b.String(), nil
}
