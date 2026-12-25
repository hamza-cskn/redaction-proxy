package detect

import (
	"path"
	"slices"
	"strings"

	"redactproxy/internal/store"
)

// In paranoid mode a word that a guess takes for a secret is matched in all text, and a
// project has most words as names: in ImportError, in aws-sdk/credentials, in a file's
// name. What is certainly a name is no value in this mode either (Projector.learnNames):
// the value is hidden where it was found and stays a name elsewhere, like a password
// that is a word of the code (CodeWord). It is certain
//
//   - for a word in the code of a source file, also as a part of a longer name there,
//   - for a word joined with signs or numbers (base64url, change-email), which can be a
//     password more easily, only where nothing else than a name stands: what is called,
//     imported or needed as a package, the key of an object, the host of an address and
//     the name of a file.

// joinedNameRE is a name of words and numbers, and of signs between them.
var joinedNameRE = re(`^@?[\p{L}_][\p{L}0-9_]*(?:(?:[.\-/|:+]|\\{1,2})[\p{L}0-9_]+)*$`)

// joinedName reports whether v can be such a name: it reads as text, and has not the
// shape of a password.
func joinedName(v string) bool {
	return len(v) >= minTokenLen && len(v) <= 64 && joinedNameRE.MatchString(v) && textLike(v) && !Random(v) && !shaped(v, false)
}

// codePiece reports whether v is a word and signs of a language, which a rule took with
// it from a comment or a text: "config,", ":CaseFold".
func codePiece(v string) bool {
	w := strings.Trim(v, ",;:()[]{}*&")
	return w != v && w != "" && CodeWord(w)
}

// stemRE is a file's name of letters alone, without its ending.
var stemRE = re(`^[A-Za-z]+(?:[_\-][A-Za-z]+)*$`)

func stem(name string) string {
	base := path.Base(name)
	return strings.TrimSuffix(base, path.Ext(base))
}

// certainNames adds to words the known values that the file has as a name.
func (e *Engine) certainNames(name, text string, words map[string]bool) {
	k := e.knownValues()
	if k.empty() {
		return
	}
	can := map[string]bool{} // whether a value can be a name at all
	inPath := strings.FieldsFunc(name, func(r rune) bool { return r == '/' })
	var hits []codeHit
	k.each(text, func(en *store.Entry, p knownPat, end int) {
		v := en.Value
		if p.kind != kindRaw || words[v] || en.ByUser() || en.Unmatched {
			return
		}
		ok, seen := can[v]
		if !seen {
			ok = CodeWord(v) || joinedName(v) || codePiece(v)
			can[v] = ok
		}
		if ok {
			hits = append(hits, codeHit{span{end - p.n, end}, en})
		}
	})
	if en, ok := e.store.Find(stem(name)); ok && !en.ByUser() && !en.Unmatched && stemRE.MatchString(en.Value) && wordLike(en.Value) {
		words[en.Value] = true // however it reads: ivfsoverlay
	}
	for _, dir := range inPath {
		k.each(dir, func(en *store.Entry, p knownPat, end int) {
			if v := en.Value; p.kind == kindRaw && !en.ByUser() && !en.Unmatched && whole(dir, end-p.n, end) && (CodeWord(v) || joinedName(v)) {
				words[v] = true
			}
		})
	}
	if len(hits) == 0 {
		return
	}
	src := readSource(name, text)
	for _, h := range hits {
		if v := h.en.Value; !words[v] && nameThere(name, text, v, h.span, src) {
			words[v] = true
		}
	}
}

// nameThere reports whether the known value v is certainly a name at h of the file's text.
func nameThere(name, text, v string, h span, src *source) bool {
	own := whole(text, h.s, h.e)
	if src != nil && languageOf(name) != nil && src.code(h.s, h.e) {
		return CodeWord(v) || codePiece(v) || own && (byteAt(text, h.e) == '(' && oneNameRE.MatchString(v) || !strings.ContainsAny(v, "0123456789-/:"))
	}
	return own && (inHost(text, h) || keyOfObject(name, text, h) || inPackage(text, h, src != nil))
}

// inHost reports whether text[h] is one of the names of an address's host, or some.
func inHost(text string, h span) bool {
	s, e := around(text, h.s, h.e, ".-")
	rest := text[e:min(len(text), e+maxUserinfo)]
	rest = rest[:len(rest)-len(strings.TrimLeftFunc(rest, func(r rune) bool { return r != '/' && r > ' ' && !strings.ContainsRune("\"'`<>?#", r) }))]
	return strings.HasSuffix(text[:s], "://") && strings.Contains(text[s:e], ".") && !strings.Contains(rest, "@") // no login
}

var (
	yamlKeyRE  = re(`^[ \t]*(?:- +)?["']?$`)
	keyFilesRE = re(`(?i)\.(?:ya?ml|toml)$`)
	// importedRE is a line up to what it imports, or a call up to that.
	importedRE = re(`^\s*(?:import|from|export|use|using|require|require_once|require_relative|include|extern crate|#\s*include|package|namespace|@import)\b[^=;]*$|\b(?:require|import|resolve)\(\s*["'\x60][^"'\x60\s]*$|\bfrom\s+["'][^"'\s]*$`)
	// moduleRE is a line of go.mod or go.sum, up to the version.
	moduleRE = re(`^\s*(?:require\s+|replace\s+)?([a-z0-9.\-]+\.[a-z]+/[A-Za-z0-9_./~\-]+)\s+v[0-9]`)
)

// keyOfObject reports whether text[h] is the key of an object, or in quotes a part of
// one that is a path: {"email": x}, 'email' => $x, "node_modules/base64url": {.
func keyOfObject(name, text string, h span) bool {
	s, e := around(text, h.s, h.e, "_./@-")
	if q := byteAt(text, e); s > 0 && (q == '"' || q == '\'') && text[s-1] == q {
		if s != h.s || e != h.e {
			if !strings.Contains(text[s:e], "/") {
				return false
			}
		}
		behind := strings.TrimLeft(text[e+1:min(len(text), e+64)], " \t")
		before := strings.TrimRight(text[max(0, s-1-lineWindow):s-1], " \t\r\n")
		return (strings.HasPrefix(behind, "=>") || strings.HasPrefix(behind, ":") && !strings.HasPrefix(behind, "::")) &&
			before != "" && strings.IndexByte("{,[(", before[len(before)-1]) >= 0
	}
	if s != h.s || e != h.e || !keyFilesRE.MatchString(path.Base(name)) {
		return false
	}
	line := text[strings.LastIndexByte(text[:s], '\n')+1 : s]
	behind := text[e:min(len(text), e+2)]
	return yamlKeyRE.MatchString(line) && (behind == ":" || behind == ": " || behind == ":\n" || behind == ":\r" || behind == " =")
}

// inPackage reports whether text[h] is in the name of a package that its line needs,
// imports, if it is code, or gives a version.
func inPackage(text string, h span, code bool) bool {
	v := versions{text: text}
	at, line, whole := v.line(h.s, h.e)
	if !whole {
		return false
	}
	s, e := h.s-at, h.e-at
	if code && importedRE.MatchString(line[:s]) {
		return true
	}
	if m := requiredRE.FindStringSubmatchIndex(line); m != nil && e <= m[2] {
		return true
	}
	return slices.ContainsFunc([][]int{versionPairRE.FindStringSubmatchIndex(line), moduleRE.FindStringSubmatchIndex(line)}, func(m []int) bool {
		return m != nil && m[2] <= s && e <= m[3]
	})
}
