package egress

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Helm's releases. Helm keeps each release in a Secret of its own type,
// whose one value is base64 of the gzipped JSON of the release: the chart,
// the values it was installed with and the manifest it rendered. On the
// way to the sandbox that JSON is redacted as any JSON answer is, a Secret
// in its manifest as a Secret, and packed again, so helm in the sandbox
// reads the release (helm get values, helm get manifest, helm upgrade) and
// sees markers. What helm writes goes on as it is: the proxy doesn't open a
// release on its way to the API server, so a marker helm packs into one
// stays a marker there.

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
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", false, nil
	}
	zipped := len(raw) > 3 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 0x08
	if zipped {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", false, nil
		}
		if raw, err = io.ReadAll(io.LimitReader(zr, helmReleaseLimit+1)); err != nil || len(raw) > helmReleaseLimit {
			return "", false, nil
		}
	}
	doc, err := jsontree.Parse(raw)
	rel, ok := doc.(jsontree.Object)
	if err != nil || !ok {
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
		res, err := h.e.cfg.Engine.RedactEncoded(string(dec), detect.ProfileDefault, o)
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
	res, err := h.e.cfg.Engine.RedactEncoded(string(enc), detect.ProfileDefault, o)
	if err != nil {
		return "", false, err
	}
	if res.Text == string(before) {
		return value, true, nil
	}
	// Helm reads a chart's files as base64: one that became a marker (a
	// binary file that holds a known value) is the marker in base64.
	doc, err = jsontree.Parse([]byte(res.Text))
	if rel, ok = doc.(jsontree.Object); err != nil || !ok {
		return "", false, nil
	}
	rel, err = helmChartData(rel, func(v any) (any, bool, error) {
		s, ok := v.(string)
		if _, err := base64.StdEncoding.DecodeString(s); !ok || err == nil {
			return v, false, nil
		}
		return base64.StdEncoding.EncodeToString([]byte(s)), true, nil
	})
	if err != nil {
		return "", false, err
	}
	if enc, err = jsontree.Encode(rel); err != nil {
		return "", false, nil
	}
	if zipped {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.Write(enc)
		zw.Close()
		enc = buf.Bytes()
	}
	return base64.StdEncoding.EncodeToString(enc), true, nil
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
		res, err := h.e.cfg.Engine.RedactAs(doc, marker.Token, "kube-secret", o)
		if err != nil {
			return "", err
		}
		lead := ""
		if strings.HasPrefix(doc, "\n") {
			lead = "\n" // the end of the line that parts the documents
		}
		return lead + "# " + res.Text + "\n", nil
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
			value, ok := yamlScalar(e[2], lines[i+1:j], m[1] == "data")
			if !ok {
				return whole()
			}
			entry := strings.Join(lines[i:j], "")
			i = j
			if value == "" {
				b.WriteString(entry)
				continue
			}
			encode := false
			if m[1] == "data" {
				if dec, err := base64.StdEncoding.DecodeString(value); err == nil && len(dec) > 0 && utf8.Valid(dec) {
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
			b.WriteString(l[:ind] + e[1] + ": " + nv)
			if strings.HasSuffix(entry, "\n") {
				b.WriteString("\n")
			}
		}
	}
	if kubeIndicated([]byte(rest.String()), true) {
		return whole() // a Secret inside another object (a List)
	}
	return b.String(), nil
}

// yamlScalar returns the scalar that starts with first, what follows a key
// on its line, and goes on over more, the deeper lines below it; joined,
// if the value is base64. It reports false for what isn't a scalar it can
// read (a flow collection, an anchor, an alias, a tag).
func yamlScalar(first string, more []string, joined bool) (string, bool) {
	sep := " "
	if joined {
		sep = ""
	}
	var cont []string
	for _, l := range more {
		cont = append(cont, strings.TrimSpace(l))
	}
	switch {
	case first == "":
		// A plain scalar that starts on the next line, or a collection:
		// hidden as it reads.
		if joined {
			return strings.Join(cont, ""), true
		}
		return strings.Join(cont, "\n"), true
	case yamlBlockRE.MatchString(first):
		if joined {
			return strings.Join(cont, ""), true
		}
		return strings.TrimRight(dedent(more), "\n"), true
	case strings.ContainsRune("{[&*!|>%@`", rune(first[0])):
		return "", false
	}
	if len(cont) == 0 {
		if m := yamlDoubleRE.FindStringSubmatch(first); m != nil {
			if u, err := strconv.Unquote(m[1]); err == nil {
				return u, true
			}
			return m[1][1 : len(m[1])-1], true
		}
		if m := yamlSingleRE.FindStringSubmatch(first); m != nil {
			return strings.ReplaceAll(m[1], "''", "'"), true
		}
		if first[0] != '"' && first[0] != '\'' {
			first = yamlCommentRE.ReplaceAllString(first, "")
		}
		return first, true
	}
	// A scalar over several lines, plain or quoted: as it reads joined.
	return strings.Trim(strings.Join(append([]string{first}, cont...), sep), `"'`), true
}

// dedent returns lines without the indentation they share.
func dedent(lines []string) string {
	n := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if ind := len(l) - len(strings.TrimLeft(l, " ")); n < 0 || ind < n {
			n = ind
		}
	}
	var b strings.Builder
	for _, l := range lines {
		if len(l) >= n && n > 0 {
			l = l[n:]
		}
		b.WriteString(l)
	}
	return b.String()
}

// onlyMarkers reports whether s is registered markers and nothing else but
// white space.
func (h *handler) onlyMarkers(s string) bool {
	ms := marker.FindAll(s)
	if len(ms) == 0 || h.e.cfg.Store == nil {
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
