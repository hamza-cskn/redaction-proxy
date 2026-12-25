package detect

import (
	"cmp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The rules know a secret by its name in English. A text with such names in
// another language is read once more with these in English (inEnglish): there
// şifre= counts as password= does, in the same places and with the same
// exceptions. What is found is what the text as it stands holds, and that.

// otherNames are names of secrets in other languages, by what they are in
// English. A letter with an accent is meant without it too, and "~" is a blank,
// "_", "-", ".", an apostrophe or nothing. Behind "<" stands one that is none at
// the end of a longer word (projeton), and before ">" one that is always as it is
// here (paroles).
//
// Left out is what means something else too often: the words for a key alone
// (anahtar, Schlüssel, clé, clave, chave, chiave, klucz, ключ), for what is
// hidden (gizli, geheim) and for a code (κωδικός, sandi), and Italian "parola"
// (otherWord).
var otherNames = []struct{ english, names string }{
	{"password", "şifre parola passwort passwoert kennwort kennwoert mot~de~passe mots~de~passe <mdp> " +
		"contraseña contrasenia contrasenya clave~de~acceso senha palavra~passe palavra~de~passe " +
		"parola~d~ordine parola~d~accesso parola~di~accesso wachtwoord hasło hasła heslo hesla " +
		"lösenord passord adgangskode kodeord salasana lykilorð aðgangsorð " +
		"пароль пароля пароли паролі <parol> κωδικός~πρόσβασης συνθηματικό " +
		"密码 密碼 口令 パスワード 暗証番号 비밀번호 암호 패스워드 " +
		"<mật~khẩu <kata~sandi <kata~laluan كلمة~المرور كلمة~مرور كلمة~السر كلمة~سر"},
	{"secretkey", "gizli~anahtar şifreleme~anahtar imza~anahtar imzalama~anahtar lisans~anahtar uygulama~anahtar geheimer~schlüssel geheimer~schluessel geheimschlüssel geheimschluessel " +
		"<clé~secrète clave~secreta chave~secreta chiave~segreta geheime~sleutel tajny~klucz klucz~tajny " +
		"tajný~klíč tajný~kľúč hemlig~nyckel hemmelig~nøgle hemmelig~noegle hemmelig~nøkkel hemmelig~noekkel " +
		"salainen~avain секретный~ключ секретний~ключ μυστικό~κλειδί 密钥 密鑰 秘钥 秘鑰 金鑰 " +
		"シークレットキー 秘密キー 비밀~키 시크릿~키 <khóa~bí~mật kunci~rahasia المفتاح~السري مفتاح~سري"},
	{"privatekey", "özel~anahtar privater~schlüssel privater~schluessel privatschlüssel privatschluessel " +
		"<clé~privée clave~privada chave~privada chiave~privata privé~sleutel prywatny~klucz klucz~prywatny " +
		"soukromý~klíč privátní~klíč súkromný~kľúč privat~nyckel privat~nøgle privat~noegle privat~nøkkel " +
		"privat~noekkel yksityinen~avain приватный~ключ закрытый~ключ приватний~ключ закритий~ключ " +
		"ιδιωτικό~κλειδί 私钥 私鑰 秘密鍵 개인~키 <khóa~riêng kunci~pribadi kunci~privat المفتاح~الخاص مفتاح~خاص"},
	{"apikey", "api~anahtar api~schlüssel api~schluessel <clé~api <clé~d~api <clé~de~l~api clave~api clave~de~api " +
		"clave~de~la~api chave~api chave~de~api chave~da~api chiave~api chiave~dell~api api~sleutel klucz~api " +
		"klíč~api api~klíč api~kľúč api~nyckel api~nøgle api~noegle api~nøkkel api~noekkel api~avain " +
		"api~ключ ключ~api κλειδί~api api~キー api~키 <khóa~api kunci~api مفتاح~api"},
	{"accesskey", "erişim~anahtar zugriffsschlüssel zugriffsschluessel zugangsschlüssel zugangsschluessel <clé~d~accès " +
		"chiave~di~accesso toegangssleutel klucz~dostępu přístupový~klíč ключ~доступа ключ~доступу " +
		"アクセスキー 액세스~키 kunci~akses"},
	{"token", "<jeton tokeni erişim~belirteç токен токена 令牌 トークン 토큰"},
	// Whose it is: a password that is the user's name is none (userNamed).
	{user, "kullanıcı~ad kullanıcı benutzername benutzer nom~d~utilisateur utilisateur nombre~de~usuario usuario " +
		"nome~de~usuário nome~utente <utente gebruikersnaam gebruiker nazwa~użytkownika użytkownik " +
		"uživatelské~jméno uživatel användarnamn användare brugernavn bruger brukernavn bruker käyttäjätunnus käyttäjä " +
		"имя~пользователя пользователь логин ім'я~користувача користувач логін όνομα~χρήστη χρήστης utilizator " +
		"用户名 用户 用戶名 账号 帐号 ユーザー名 ユーザー 사용자~이름 사용자 아이디 tên~đăng~nhập nama~pengguna " +
		"pengguna اسم~المستخدم المستخدم"},
}

const user = "user"

// notNames are words that end in a name and are none: Portuguese for "draws" and
// "review", Turkish for "deciphered".
var notNames = words("desenha desenhas redesenha redesenhas resenha resenhas desifre")

// namesEndRE is how a name can end, without accents: in the plural, or as
// Turkish says whose it is and what is done with it (şifresi, parolanız,
// şifrelerini, jetonunuz). Nothing else may: şifreli is encrypted, şifreleme is
// encryption.
var namesEndRE = re(`^(?:(?:l[ae]r)?(?:[iu]?m(?:[iu]z)?|[iu]?n(?:[iu]z)?|s?[iu])?(?:n?[iuae]|y[iuae]|n?[iu]n|n?d[ae]n?|yl[ae])?|` +
	`e?[st]|er[ns]?|en|ene|nya)$`)

// otherName is one of otherNames.
type otherName struct {
	english string
	parts   []string // in small letters without accents
	long    int      // the longest of them, which is looked for
	alone   bool     // no part of a longer word
	fixed   bool     // without another ending
}

// nameParts finds the longest part of each otherName, and namesBy has the names by
// the number that it gives such a part.
var nameParts, namesBy = func() (*automaton, [][]otherName) {
	var parts []string
	var by [][]otherName
	for _, g := range otherNames {
		for _, w := range strings.Fields(g.names) {
			n := otherName{english: g.english}
			w, n.alone = strings.CutPrefix(w, "<")
			w, n.fixed = strings.CutSuffix(w, ">")
			n.parts = strings.Split(fold(w).text, "~")
			for i, p := range n.parts {
				if len(p) > len(n.parts[n.long]) {
					n.long = i
				}
			}
			i := slices.Index(parts, n.parts[n.long])
			if i < 0 {
				i, parts, by = len(parts), append(parts, n.parts[n.long]), append(by, nil)
			}
			by[i] = append(by[i], n)
		}
	}
	return newAutomaton(parts), by
}()

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// unaccented is the letter that others are with an accent, or in another form.
var unaccented = func() map[rune]rune {
	m := map[rune]rune{'\u00a0': ' ', '\u202f': ' ', '’': '\''}
	for _, g := range strings.Fields("aáàâãäåāăąạảấầẩẫậắằẳẵặ cçćč dđďð eéèêëēėęěẹẻẽếềểễệ gğģ iíìîïīįıịỉĩ kķ lłľĺļ nñńňņ " +
		"oóòôõöøőơọỏốồổỗộớờởỡợ rřŕ sşśšș tťțţ uúùûüůűųūưụủũứừửữự yýÿỳỷỹỵ zźżž αά ハバパ トド εέ ηή ιίϊΐ οό υύϋΰ ωώ σς её иѝй ії") {
		rs := []rune(g)
		for _, r := range rs[1:] {
			m[r] = rs[0]
		}
	}
	return m
}()

// folded is a text in small letters without accents.
type folded struct {
	text string
	// from says where its bytes were: those at from[i][0] and behind it
	// from[i][1] bytes further on. Without it, where they are.
	from [][2]int
}

func fold(s string) folded {
	if ascii(s) {
		return folded{text: strings.ToLower(s)}
	}
	var f folded
	var b strings.Builder
	b.Grow(len(s))
	for i, moved := 0, 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		switch {
		case r == utf8.RuneError && n == 1: // no letter: as it is
			b.WriteByte(s[i-1])
		case !unicode.Is(unicode.Mn, r): // an accent of its own is dropped
			r = unicode.ToLower(r)
			if u, ok := unaccented[r]; ok {
				r = u
			}
			b.WriteRune(r)
		}
		if i-b.Len() != moved {
			moved = i - b.Len()
			if k := len(f.from); k > 0 && f.from[k-1][0] == b.Len() {
				f.from[k-1][1] = moved
			} else {
				f.from = append(f.from, [2]int{b.Len(), moved})
			}
		}
	}
	f.text = b.String()
	return f
}

// was returns where the byte at i was.
func (f folded) was(i int) int {
	if n := sort.Search(len(f.from), func(n int) bool { return f.from[n][0] > i }); n > 0 {
		return i + f.from[n-1][1]
	}
	return i
}

// inWord reports whether a word goes on at i of text: a letter stands on both
// sides, and the one behind begins none, as the S of dbSifre does.
func inWord(text string, i int) bool {
	before, _ := utf8.DecodeLastRuneInString(text[:i])
	r, n := utf8.DecodeRuneInString(text[i:])
	if !unicode.IsLetter(before) && !unicode.IsMark(before) || !unicode.IsLetter(r) {
		return false
	}
	if !unicode.IsUpper(r) {
		return true
	}
	if next, _ := utf8.DecodeRuneInString(text[i+n:]); unicode.IsUpper(before) {
		return !unicode.IsLower(next)
	}
	return !unicode.IsLower(before) // 密码Hash
}

// longestEnd is more letters than an ending has (namesEndRE), or one of notNames.
const longestEnd = 16

// wordEnd returns where the word that goes on at i of text ends, or a place in it
// that is further than any ending.
func wordEnd(text string, i int) int {
	for range longestEnd {
		if i == len(text) || !inWord(text, i) {
			break
		}
		_, n := utf8.DecodeRuneInString(text[i:])
		i += n
	}
	return i
}

// at returns where in text n stands, if its longest part ends at e of f.
func (n otherName) at(text string, f folded, e int) (span, bool) {
	s := e - len(n.parts[n.long])
	const joints = " _-.'"
	for k := n.long - 1; k >= 0; k-- {
		if s > 0 && strings.IndexByte(joints, f.text[s-1]) >= 0 {
			s--
		}
		if !strings.HasSuffix(f.text[:s], n.parts[k]) {
			return span{}, false
		}
		s -= len(n.parts[k])
	}
	for _, p := range n.parts[n.long+1:] {
		if e < len(f.text) && strings.IndexByte(joints, f.text[e]) >= 0 {
			e++
		}
		if !strings.HasPrefix(f.text[e:], p) {
			return span{}, false
		}
		e += len(p)
	}
	at := span{f.was(s), f.was(e)}
	if humps(text[at.s:at.e]) >= len(n.parts) { // tokenIn
		return span{}, false
	}
	if inWord(text, at.s) && (n.alone || notNames[fold(wordAt(text, at.s)).text]) {
		return span{}, false
	}
	end := wordEnd(text, at.e)
	if end > at.e && (n.fixed || !namesEndRE.MatchString(fold(text[at.e:end]).text)) {
		return span{}, false
	}
	at.e = end
	return at, !partOfPassword(text, at) && !(isParola(text[at.s:at.e]) && otherWord(text, at))
}

// humps returns how often a word begins with a capital within s.
func humps(s string) (n int) {
	before := rune(0)
	for _, r := range s {
		if unicode.IsUpper(r) && unicode.IsLower(before) {
			n++
		}
		before = r
	}
	return n
}

// wordAt returns the word around i of text, or as much of it as wordEnd looks at.
func wordAt(text string, i int) string {
	s := i
	for range longestEnd {
		if s == 0 || !inWord(text, s) {
			break
		}
		_, n := utf8.DecodeLastRuneInString(text[:s])
		s -= n
	}
	return text[s:wordEnd(text, i)]
}

var (
	// numberBehindRE and nameGoesOnRE tell a password that begins with a name
	// (şifre123, Passwort!24) from a name with a number: sifre_2 = "…".
	numberBehindRE = re(`^[!@#$%^&*._+\-]{0,2}[0-9]`)
	nameGoesOnRE   = re(`^[A-Za-z0-9_.\-]*["'\]]?[ \t]*[=:]`)
	// italianRE are words beside an Italian "parola", which is one too. None is a
	// word in Romanian or Turkish, or the name of the language, which a list of them
	// has.
	italianRE = re(`\b(?:letter[ae]|fras[ei]|vocabol[oi]|dizionari[oi]|significat[oi]|definizion[ei]|sinonim[oi]|traduzion[ei]|` +
		`indovinar?e?|della|delle|dello|degli|nella|nelle|questa|chiave)\b`)
)

// partOfPassword reports whether what stands at at is no name, but a part of a
// password with a number. Those are judged as they stand.
func partOfPassword(text string, at span) bool {
	if numberBehindRE.MatchString(text[at.e:]) && !nameGoesOnRE.MatchString(text[at.e:]) {
		return true
	}
	d := at.s
	for d > 0 && isDigit(text[d-1]) {
		d--
	}
	return d < at.s && (d == 0 || !isKeyByte(text[d-1]))
}

func isParola(name string) bool { return fold(name).text == "parola" }

// otherWord reports whether "parola", at at of text, is Italian for a word: no
// part of a longer name (db_parola), and with other Italian ones near it.
func otherWord(text string, at span) bool {
	if at.s > 0 && isKeyByte(text[at.s-1]) || at.e < len(text) && isKeyByte(text[at.e]) {
		return false
	}
	const near = 300
	return italianRE.MatchString(fold(text[max(0, at.s-near):min(len(text), at.e+near)]).text)
}

// signs are those of a text in Chinese, Japanese, French or Arabic that stand
// around a name and its value as ours do: 密码：…
var signs = map[rune]string{'：': ":", '＝': "=", '，': ",", '；': ";", '、': ",", '。': " ", '（': "(", '）': ")",
	'“': `"`, '”': `"`, '「': `"`, '」': `"`, '\u3000': " ", '\u00a0': " ", '\u202f': " ", '،': ",", '؛': ";"}

// reading is a text with the names of secrets in English.
type reading struct {
	text string
	// at are the places where it differs: at[i][0] in the text it was made of,
	// at[i][1] in it.
	at [][2]span
}

// inEnglish returns text with the names of secrets in English, or nil if it has
// none in another language.
func inEnglish(text string) *reading {
	f := fold(text)
	type named struct {
		span
		english string
	}
	var found, users []named
	nameParts.match(f.text, func(part, end int) {
		for _, n := range namesBy[part] {
			at, ok := n.at(text, f, end)
			switch {
			case ok && n.english == user:
				users = append(users, named{at, user})
			case ok:
				found = append(found, named{at, n.english})
			}
		}
	})
	if len(found) == 0 {
		return nil
	}
	found = append(found, users...)
	if !ascii(text) {
		for i, r := range text {
			if s, ok := signs[r]; ok {
				found = append(found, named{span{i, i + utf8.RuneLen(r)}, s})
			}
		}
	}
	slices.SortStableFunc(found, func(a, b named) int { return cmp.Or(a.s-b.s, b.e-a.e) })
	r, b, last := &reading{}, strings.Builder{}, 0
	for _, n := range found {
		if n.s < last {
			continue // in a longer one
		}
		b.WriteString(text[last:n.s])
		s := b.Len()
		b.WriteString(inCaseOf(text[n.s:n.e], n.english))
		r.at = append(r.at, [2]span{n.span, {s, b.Len()}})
		last = n.e
	}
	b.WriteString(text[last:])
	r.text = b.String()
	return r
}

// inCaseOf returns english with a capital if name begins with one: the name of a
// variable goes by it, dbSifre.
func inCaseOf(name, english string) string {
	if first, _ := utf8.DecodeRuneInString(name); unicode.IsUpper(first) {
		return strings.ToUpper(english[:1]) + english[1:]
	}
	return english
}

// other returns where the offset i of the one text (0: the one it was made of,
// 1: the one in English) is in the other. In a name that is its beginning, or for
// the end of something its end.
func (r *reading) other(from, i int, end bool) int {
	n := sort.Search(len(r.at), func(n int) bool { return r.at[n][from].s > i })
	if n == 0 {
		return i
	}
	at := r.at[n-1]
	switch one, two := at[from], at[1-from]; {
	case i >= one.e:
		return i - one.e + two.e
	case end && i > one.s:
		return two.e
	default:
		return two.s
	}
}

func (r *reading) span(from int, s span) span {
	return span{r.other(from, s.s, false), r.other(from, s.e, true)}
}

// source returns src for the text in English.
func (r *reading) source(src *source) *source {
	if src == nil {
		return nil
	}
	out := &source{lits: make([]literal, len(src.lits))}
	for i, l := range src.lits {
		out.lits[i] = literal{r.span(0, l.span), r.span(0, l.in)}
	}
	return out
}

// back returns fs, found in the text in English, where they are in the text it was
// made of.
func (r *reading) back(fs []Finding) []Finding {
	for i, f := range fs {
		s := r.span(1, span{f.Start, f.End})
		fs[i].Start, fs[i].End = s.s, s.e
	}
	return fs
}

// inAnyLanguage returns what find finds in text, by the names of secrets in other
// languages too.
func inAnyLanguage(text string, find func(string) []Finding) []Finding {
	fs := find(text)
	if r := inEnglish(text); r != nil {
		fs = append(fs, r.back(find(r.text))...)
	}
	return fs
}

// scanInEnglish returns what scanText finds in text by the names of secrets in
// other languages.
func (e *Engine) scanInEnglish(text string, p Profile, depth int, src *source) []Finding {
	r := inEnglish(text)
	if r == nil {
		return nil
	}
	read := r.source(src)
	fs := e.scanText(r.text, p, depth, read)
	if read != nil {
		for v, t := range read.names {
			if strings.Contains(text, v) {
				src.name(v, t)
			}
		}
	}
	return slices.DeleteFunc(r.back(fs), func(f Finding) bool {
		return strings.HasPrefix(f.Rule, "known-value") || // they are looked for in text as it is
			!e.paranoid && f.isSentence(text)
	})
}

// namedInAny returns the literals of src, the source text, that a secret's name
// says are one, in any language (namedLiterals).
func namedInAny(text string, src *source) []Finding {
	fs := namedLiterals(text, src)
	if r := inEnglish(text); r != nil {
		fs = append(fs, r.back(namedLiterals(r.text, r.source(src)))...)
	}
	return fs
}

// EnglishName returns name in English if it is a secret's in another language.
func EnglishName(name string) string {
	if r := inEnglish(name); r != nil {
		return r.text
	}
	return name
}

// inKeysEnglish returns the name key in English, and value as it is judged under
// it: with these names in English too, if key is in another language. So
// "şifre": "Şifreniz" is a label, as "password": "Your password" is, and a
// document has a password if one of its members has that name.
func inKeysEnglish(key, value string) (string, string) {
	r := inEnglish(key)
	switch {
	case r != nil && sentence(value):
		return r.text, ""
	case r != nil:
		return r.text, EnglishName(value)
	case JSONDocument(value):
		return key, EnglishName(value)
	}
	return key, value
}

// unspacedRE are four letters or more of a script that has no blanks between its
// words, or is typed as nobody types a password.
var unspacedRE = re(`[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}ー]{4,}`)

// sentence reports whether value, which a name in such a script stands before, is
// what is said about it: 密码：请联系管理员.
func sentence(value string) bool {
	return unspacedRE.MatchString(value) && !strings.ContainsAny(value, "0123456789")
}

// isSentence reports whether f found one in text, or a line of one.
func (f Finding) isSentence(text string) bool {
	return f.line != nil && f.line.said || f.line == nil && sentence(text[f.Start:f.End])
}
