package detect

import (
	"maps"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// otherLanguages give a password its name in another language. What the tables of
// tests say of the English one holds for these (tokRun, sourceRun).
var otherLanguages = map[string]*strings.Replacer{
	"Turkish": strings.NewReplacer("password", "şifre", "Password", "Şifre", "PASSWORD", "ŞİFRE"),
	"French":  strings.NewReplacer("password", "mot_de_passe", "Password", "MotDePasse", "PASSWORD", "MOT_DE_PASSE"),
}

// decomposed has the letters with an accent in two parts, as a Mac writes them in
// the name of a file, and what is copied from there.
var decomposed = strings.NewReplacer("ş", "s\u0327", "ı", "ı", "ğ", "g\u0306", "ç", "c\u0327", "ö", "o\u0308", "ü", "u\u0308", "ä", "a\u0308",
	"é", "e\u0301", "è", "e\u0300", "ñ", "n\u0303", "ã", "a\u0303", "ý", "y\u0301", "í", "i\u0301", "č", "c\u030c", "å", "a\u030a", "ậ", "a\u0323\u0302",
	"ẩ", "a\u0302\u0309", "ó", "o\u0301", "й", "и\u0306", "ό", "ο\u0301", "ί", "ι\u0301", "ό", "ο\u0301", "パ", "ハ\u309a", "ド", "ト\u3099")

// What a secret is called in another language says as much as its name in English,
// however it is written: in capitals, with its accents or without, as the name of
// a variable, a member or an option. A "_" is a blank here.
func TestNamesInOtherLanguages(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for language, names := range map[string]map[marker.Type]string{
		"Turkish": {
			marker.Password:   "şifre sifre şifresi sifresi şifreniz şifrem şifreler şifreleri şifrelerimiz parola parolası parolasi parolanız",
			marker.APIKey:     "gizli_anahtar gizli_anahtarı api_anahtarı api_anahtari erişim_anahtarı erisim_anahtari şifreleme_anahtarı sifreleme_anahtari imza_anahtarı lisans_anahtarı uygulama_anahtarı",
			marker.PrivateKey: "özel_anahtar ozel_anahtar", marker.Token: "jeton jetonu jetonunuz erisim_jetonu erisim_tokeni tokeniniz erişim_belirteci"},
		"German": {
			marker.Password: "Passwort Passwörter Passwoerter Kennwort Kennwörter",
			marker.APIKey:   "geheimer_Schlüssel geheimer_Schluessel API-Schlüssel api_schluessel Zugriffsschlüssel Zugangsschluessel", marker.PrivateKey: "privater_Schlüssel privater_schluessel"},
		"French": {
			marker.Password: "mot_de_passe mots_de_passe motdepasse mdp",
			marker.APIKey:   "clé_secrète cle_secrete clé_API cle_api clé_d'API clé_d'accès cle_d_acces", marker.PrivateKey: "clé_privée cle_privee", marker.Token: "jeton jetons"},
		"Spanish": {
			marker.Password: "contraseña contraseñas contrasena contrasenia clave_de_acceso",
			marker.APIKey:   "clave_secreta clave_API clave_de_API clave_de_la_API", marker.PrivateKey: "clave_privada"},
		"Catalan": {marker.Password: "contrasenya"},
		"Portuguese": {
			marker.Password: "senha senhas palavra-passe palavra_passe",
			marker.APIKey:   "chave_secreta chave_API chave_de_API chave_da_API", marker.PrivateKey: "chave_privada"},
		"Italian": {
			marker.Password: "parola_d'ordine parola_d'accesso parola_di_accesso",
			marker.APIKey:   "chiave_segreta chiave_API chiave_dell'API chiave_di_accesso", marker.PrivateKey: "chiave_privata"},
		"Dutch": {
			marker.Password: "wachtwoord wachtwoorden",
			marker.APIKey:   "geheime_sleutel API-sleutel toegangssleutel", marker.PrivateKey: "privésleutel prive_sleutel"},
		"Polish": {
			marker.Password: "hasło haslo hasła hasla",
			marker.APIKey:   "tajny_klucz klucz_tajny klucz_API klucz_dostępu klucz_dostepu", marker.PrivateKey: "klucz_prywatny prywatny_klucz"},
		"Czech": {
			marker.Password: "heslo hesla",
			marker.APIKey:   "tajný_klíč tajny_klic klíč_API přístupový_klíč pristupovy_klic", marker.PrivateKey: "soukromý_klíč soukromy_klic privátní_klíč"},
		"Swedish": {
			marker.Password: "lösenord losenord lösenordet",
			marker.APIKey:   "hemlig_nyckel API-nyckel", marker.PrivateKey: "privat_nyckel"},
		"Danish": {
			marker.Password: "adgangskode adgangskoden kodeord",
			marker.APIKey:   "hemmelig_nøgle hemmelig_noegle API-nøgle api_nogle", marker.PrivateKey: "privat_nøgle"},
		"Norwegian": {
			marker.Password: "passord passordet",
			marker.APIKey:   "hemmelig_nøkkel API-nøkkel api_noekkel api_nokkel", marker.PrivateKey: "privat_nøkkel"},
		"Finnish":   {marker.Password: "salasana salasanat", marker.APIKey: "salainen_avain API-avain", marker.PrivateKey: "yksityinen_avain"},
		"Icelandic": {marker.Password: "lykilorð aðgangsorð"},
		"Russian": {
			marker.Password: "пароль пароля пароли",
			marker.APIKey:   "секретный_ключ ключ_API API-ключ ключ_доступа", marker.PrivateKey: "приватный_ключ закрытый_ключ", marker.Token: "токен токена"},
		"Ukrainian": {
			marker.Password: "пароль паролі",
			marker.APIKey:   "секретний_ключ ключ_доступу", marker.PrivateKey: "приватний_ключ закритий_ключ", marker.Token: "токен"},
		"Greek": {
			marker.Password: "κωδικός_πρόσβασης κωδικος_προσβασης συνθηματικό",
			marker.APIKey:   "μυστικό_κλειδί κλειδί_API", marker.PrivateKey: "ιδιωτικό_κλειδί"},
		"Chinese": {
			marker.Password: "密码 密碼 口令 数据库密码",
			marker.APIKey:   "密钥 密鑰 金鑰 API密钥 API_密钥", marker.PrivateKey: "私钥 私鑰", marker.Token: "令牌 访问令牌"},
		"Japanese": {
			marker.Password: "パスワード 暗証番号",
			marker.APIKey:   "シークレットキー 秘密キー APIキー API_キー アクセスキー", marker.PrivateKey: "秘密鍵", marker.Token: "トークン アクセストークン"},
		"Korean": {
			marker.Password: "비밀번호 암호 패스워드",
			marker.APIKey:   "비밀_키 비밀키 시크릿_키 API_키 액세스_키", marker.PrivateKey: "개인_키 개인키", marker.Token: "토큰"},
		"Vietnamese": {
			marker.Password: "mật_khẩu mat_khau matkhau",
			marker.APIKey:   "khóa_bí_mật khoa_bi_mat khóa_API", marker.PrivateKey: "khóa_riêng khoa_rieng"},
		"Indonesian": {
			marker.Password: "kata_sandi katasandi",
			marker.APIKey:   "kunci_rahasia kunci_API kunci_akses", marker.PrivateKey: "kunci_privat kunci_pribadi"},
		"Malay": {marker.Password: "kata_laluan"},
		"Arabic": {
			marker.Password: "كلمة_المرور كلمة_مرور كلمة_السر",
			marker.APIKey:   "المفتاح_السري مفتاح_API", marker.PrivateKey: "المفتاح_الخاص"},
	} {
		for typ, names := range names {
			for _, name := range strings.Fields(names) {
				words := strings.ReplaceAll(name, "_", " ")
				forms := []string{
					words + ": VALUE\n",
					decomposed.Replace(words) + ": VALUE\n",
					"DB_" + strings.ToUpper(strings.ReplaceAll(name, "'", "_")) + "=VALUE\n",
					"db" + inOneWord(name) + " = \"VALUE\"\n",
					`{"port": 8080, "` + words + `": "VALUE"}`,
				}
				if strings.ToUpper(name) != strings.ToLower(name) { // no option is called 密码
					forms = append(forms, "app --"+strings.ReplaceAll(name, "_", "-")+" VALUE --port 8080\n")
				}
				for _, form := range forms {
					if got, want := shownNew(t, e, form), strings.Replace(form, "VALUE", "<"+string(typ)+">", 1); got != want {
						t.Errorf("%s: %q, want %q", language, got, want)
					}
				}
			}
		}
	}
	for _, form := range []string{"DB_RENK=VALUE", "renk: VALUE", `{"port": 8080, "renk": "VALUE"}`} { // it is the name that says it
		if got := shownNew(t, e, form); strings.Contains(got, "<") {
			t.Errorf("a colour: %q", got)
		}
	}
}

// shownNew returns what e shows of form with a value for VALUE that it doesn't know
// yet, and <type> for a marker. It looks random, whatever its letters are, as a key
// has to.
func shownNew(t *testing.T, e *Engine, form string) string {
	t.Helper()
	v := "9xQ4" + testkit.Entropy(20, 1000+uint64(len(e.store.Entries())))
	res, err := e.Redact(strings.Replace(form, "VALUE", v, 1), ProfileDefault, store.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	return markerTypeRE.ReplaceAllString(standin.Markers(e.store, res.Text), "<$1>")
}

// inOneWord returns the words of name as in dbUserPassword.
func inOneWord(name string) string {
	var b strings.Builder
	for _, w := range strings.FieldsFunc(name, func(r rune) bool { return strings.ContainsRune("_-'", r) }) {
		r, n := utf8.DecodeRuneInString(w)
		b.WriteRune(unicode.ToUpper(r))
		b.WriteString(w[n:])
	}
	return b.String()
}

// Words that hold a name, or are like one, and mean something else. A value stands
// behind each that would be hidden behind the name.
func TestWordsThatAreNoNames(t *testing.T) {
	e, _ := newEngine(t, Config{})
	for language, names := range map[string]string{
		// Encryption, encrypted, unencrypted, to encrypt, the reader of a cipher; the
		// word for a key, a hidden one, a visible one.
		"Turkish": "şifreleme sifreleme şifreli sifreli şifresiz şifrele şifrelendi şifreleyici deşifre anahtar gizli açık_anahtar birincil_anahtar belirteç",
		"German":  "Passwortschutz Passwortlänge Schlüssel öffentlicher_Schlüssel geheim Geheimnis",
		// Words, the lyrics of a song; projects.
		"French":     "parole paroles clé cles clé_publique projeton projetons secret_de_la_clé",
		"Spanish":    "clave claves clave_primaria clave_pública llave",
		"Portuguese": "desenha redesenha resenha resenhas chave chaves palavra-chave chave_primária chave_de_acesso",
		"Italian":    "parole parola_chiave chiave chiavi chiave_primaria chiave_pubblica",
		"Dutch":      "sleutel primaire_sleutel wachtwoordbeleid",
		"Polish":     "klucz klucz_publiczny klucz_główny hasłowy",
		"Czech":      "klíč veřejný_klíč",
		"Swedish":    "nyckel publik_nyckel",
		"Russian":    "ключ открытый_ключ публичный_ключ",
		"Greek":      "κωδικός κλειδί",
		"Chinese":    "密码学 密码长度 公钥 键",
		"Japanese":   "公開鍵 鍵 キー",
		"Korean":     "암호화 공개_키 키",
		"Vietnamese": "khóa khóa_công_khai khẩu_hiệu",
		"Indonesian": "sandi kunci kunci_publik",
		"Arabic":     "كلمة مفتاح",
		"none":       "mdpi rmdp sifrex parolee parolees senhal contrasena1x tokenIndex tokenized tokenizer",
	} {
		for _, name := range strings.Fields(names) {
			words := strings.ReplaceAll(name, "_", " ")
			for _, form := range []string{
				words + ": VALUE\n",
				strings.ToUpper(name) + "=VALUE\n",
				"db" + inOneWord(name) + " = \"VALUE\"\n",
				`{"port": 8080, "` + words + `": "VALUE"}`,
			} {
				if got := shownNew(t, e, form); strings.Contains(got, "<") {
					t.Errorf("%s: %q", language, got)
				}
			}
		}
	}
}

// "parola" is a password in Turkish and in Romanian, and in Italian it is any
// word. What stands beside it tells them apart.
func TestParolaIsAWordInItalian(t *testing.T) {
	v := pwValue(12)
	pw := func(name, before, after string) tokCase {
		return tokRedact(name, before+v+after, v, marker.Password).keeping(before, after)
	}
	tokRun(t, []tokCase{
		pw("Turkish", "kullanıcı: ayşe\nparola: ", "\nsunucu: db\n"),
		pw("Turkish, a member", `{"kullanıcı": "ayşe", "parola": "`, `"}`),
		pw("Romanian", "utilizator: ion\nparolă: ", "\n"),
		pw("Romanian, without the accent", "# schimbă parola, toate parolele\nparola = \"", "\"\n"),
		pw("the names of languages beside it", "diller: [Türkçe, Italiano, Română]\nparola: ", "\n"),
		pw("a letter in English beside it", "# sent with the letter to the shop\nparola: ", "\n"),
		pw("alone", "parola=", ""),
		// A longer name, and the word for a password, are none of a word.
		pw("the column of an Italian table", "# la password della tabella utenti\ndb_parola = \"", "\"\n"),
		pw("the Italian password", "La parola della lingua italiana\nParola d'ordine: ", "\n"),

		tokKeep("a list of words", "parole:\n  - parola: "+v+"\n    traduzione: horse\n"),
		tokKeep("a dictionary", `[{"parola": "cavallo", "definizione": "animale a quattro zampe"}]`),
		tokKeep("a member of one", `{"lettere": 7, "parola": "`+v+`"}`),
		tokKeep("a game", "# indovina la parola\nparola = \"elefante\"\n"),
	})
}

// Chinese and Japanese have no blanks between their words, and nobody types a
// password in them: letters alone say something about it. As everywhere, what has
// a number in it, or another script, is a value.
func TestSentenceIsNoPassword(t *testing.T) {
	v := pwValue(12)
	pw := func(before, secret, after string) tokCase {
		return tokRedact(before+secret+after, before+secret+after, secret, marker.Password).keeping(before, after)
	}
	tokRun(t, []tokCase{
		tokKeep("whom to ask", "密码：请联系管理员"),
		tokKeep("whom to ask, in Japanese", "パスワード：管理者に連絡してください"),
		tokKeep("what to type", `{"密码": "请输入您的密码"}`),
		// danny-avila/LibreChat, client/src/locales/zh-Hans/translation.json
		tokKeep("whom it lets in", "请像保管密码一样保管密钥：持有密钥的任何人都可以您的身份操作"),
		pw("用户名：admin，密码：", v, "，端口：8080"),
		pw("账号：admin\n初始密码：", v, "。\n"),
		pw("ユーザー名：admin／パスワード：「", v, "」\n"),
		pw("密码：", "超级管理员2024", "\n"),
		pw("密码：", "admin888", "\n"),
	})
}

// What a name says of its value it says in any language: what the user is called is
// no password, and neither is the word for one.
func TestExceptionsInOtherLanguages(t *testing.T) {
	v := pwValue(12)
	tokRun(t, []tokCase{
		tokKeep("user as password", "KULLANICI_ADI=billing\nSIFRE=billing\n").heavy(),
		tokKeep("user as password, in German", "benutzer: billing\npasswort: billing\n"),
		tokRedact("another one than the user", "KULLANICI_ADI=billing\nSIFRE=dunning\n", "dunning", marker.Password).heavy().keeping("KULLANICI_ADI=billing"),
		tokKeep("a label", `{"şifre": "Şifre", "Passwort": "Ihr Passwort", "Mot de passe": "Password", "密码": "密码"}`),
		tokKeep("a sentence", `{"Passwort": "Geben Sie Ihr Passwort ein", "şifre": "Şifreniz en az 8 karakter olmalı"}`),
		tokKeep("a type", "şifre: string;\nparola: String\n"),
		tokKeep("a variable", "sifre = kullaniciSifresi\nparola = getParola()\nsenha = os.environ[\"SENHA\"]\n"),
		tokKeep("a token that goes in", "swap({ tokenIn: \""+v+"\", tokenOut: \""+v+"\" })"), // token'in is Turkish, tokenIn is not
		tokKeep("a constant", "sifre = DB_SIFRESI\npasswort: DB_PASSWORT,\n"),
		tokKeep("a placeholder", "SIFRE=${SIFRE}\nPAROLA=<parola>\nmot_de_passe: \"{{ mdp }}\"\n"),
		// The name begins the password: that is one with a number behind it.
		tokRedact("name and number", "password: şifre123\n", "şifre123", marker.Password),
		tokRedact("name and number under the name", "Şifre: Şifre.2024\n", "Şifre.2024", marker.Password).keeping("Şifre: "),
		tokRedact("number and name under the name", "Şifre: 123parola\n", "123parola", marker.Password).keeping("Şifre: "),
		tokRedact("a number in the name", "sifre_2 = \""+v+"\"\n", v, "").gapped(testkit.Leak), // password2 isn't one either
		tokRedact("a number in the name, in a secret file", "SIFRE_2=4821\n", "4821", "").heavy().keeping("SIFRE_2="),

		// The words for "required" and "optional" are known in English only.
		tokKeep("what the form wants", "Şifre: zorunlu\n").gapped(testkit.FalsePositive),
		// A name goes on with what it is of in the languages of the south, as few do in
		// English: password_prod isn't one either.
		tokRedact("whose it is, behind it", "senha_banco = \""+v+"\"\n", v, "").gapped(testkit.Leak),
		tokRedact("whose it is, behind it, in a secret file", "SENHA_BANCO="+v+"\n", v, "").heavy(),
		// What is known is looked for in the text as it is.
		tokKeep("known in English", "kale77şifre adlı dosya\n").after("postgres://app:kale77" + "password@db.corp-tools.io/app"),

		// miniflux/v2, internal/locale/translations/fi_FI.json: a compound of three words
		// has a blank and a hyphen in Finnish. As an option of a command that is the name.
		tokKeep("a hyphen before the name", "Google Reader -käyttäjätunnus ja -salasana vaaditaan").gapped(testkit.FalsePositive),
		// PASSWORD_EXPIRY=3600 is known for what it is.
		tokKeep("how long it holds", "SIFRE_SURESI=3600\n").heavy().gapped(testkit.FalsePositive),
	})
}

// A name can be a string of its own beside its value: a pair, the words of a
// command, the first argument of a call.
func TestNameBesideItsValueInOtherLanguages(t *testing.T) {
	v := pwValue(12)
	pw := func(name, before, after string) tokCase {
		return tokRedact(name, before+v+after, v, marker.Password).keeping(before, after)
	}
	tokRun(t, []tokCase{
		pw("a pair in JSON", `[{"name": "PORT", "value": "8080"}, {"name": "DB_ŞİFRESİ", "value": "`, `"}]`),
		pw("a pair in JSON, the value first", `{"value": "`, `", "name": "mot de passe"}`),
		pw("a pair in YAML", "- name: DB_SIFRE\n  value: ", "\n- name: PORT\n  value: 8080\n"),
		pw("an element", `<add key="DbŞifresi" value="`, `" />`),
		pw("the words of a command", `["baglan", "--sifre", "`, `", "--port", "8080"]`),
		pw("the words of a command, no JSON", `CMD ["baglan", "--parola", "`, `"]`),
		pw("a call that sets it", `os.Setenv("DB_SIFRE", "`, `")`),
		pw("behind a word in capitals", "DBMdp = \"", "\"\n"),
		tokRedact("a header", "X-API-Anahtari: "+v+"\n", v, marker.APIKey).keeping("X-API-Anahtari: "),
		tokRedact("base64 in a secret file", `{"data": {"DB_ŞİFRESİ": "`+b64(v)+`"}}`, b64(v), marker.Password).heavy(),

		tokKeep("a colour", `[{"name": "PORT", "value": "8080"}, {"name": "RENK", "value": "`+v+`"}]`),
		tokKeep("the words of a command, a colour", `["baglan", "--renk", "`+v+`"]`),
		tokKeep("the word for it", `{"name": "şifre", "value": "Şifre"}`),
		tokKeep("the word for it in another language", `{"name": "passwort", "value": "parola"}`),
	})
}

// The names count at each door through which one comes without a text around it.
func TestNameOfASettingInOtherLanguages(t *testing.T) {
	v := pwValue(12)
	e, _ := newEngine(t, Config{})
	res, err := e.RedactField("DB_ŞİFRESİ", v, ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	testkit.AssertNoLeak(t, res.Text, "a field", v)
	if got := SettingSecrets("DB_SIFRESI", v); len(got) != 1 || got[0] != v {
		t.Errorf("SettingSecrets finds %q", got)
	}
	if got := SettingSecrets("DB_RENGI", v); len(got) != 0 {
		t.Errorf("SettingSecrets finds %q under the name of a colour", got)
	}
	const mail = "ayse@corp-tools.io"
	if IsAddress("SMTP_SIFRESI", mail) || !IsAddress("SMTP_KULLANICI", mail) {
		t.Error("a password in the form of an address is one, and whom a mail is from is none")
	}
	const env = "KULLANICI=billing\nSIFRE=billing\n"
	if at := strings.Index(env, "SIFRE"); !DefaultCredential(env, at, at+len("SIFRE"), "billing") || DefaultCredential(env, at, at+len("SIFRE"), "dunning") {
		t.Error("the user's name is a default password, and no other one is")
	}
}

// A value in a file of settings without quotes is one, though it reads as a name in
// code by the chance of its capitals or for a dot.
func TestPasswordLikeANameInSettings(t *testing.T) {
	e, _ := newEngine(t, Config{})
	letters := "kapi" + strings.Map(func(r rune) rune {
		if unicode.IsDigit(r) {
			return 'X'
		}
		return r
	}, testkit.Entropy(10, 41)) // as from a generator without digits
	for _, v := range []string{letters, "sunshine" + "State", "gizli." + "kelime"} {
		for file, text := range map[string]string{
			"ayarlar.ini": "[db]\nparola_password=V\n", "app.INI": "[db]\npassword = V ; the shop's\n", "db.properties": "db.password=V\n", "my.cnf": "[client]\npassword=V\n",
			"config/db.yml": "db:\n  password: V\n  port: 5432\n", "app.toml": "sifre = V\n", "nginx.conf": "db_parolası: V\n",
		} {
			if got := shownFile(t, file, strings.ReplaceAll(text, "V", v)); got != strings.ReplaceAll(text, "V", "<password>") {
				t.Errorf("%s: %q is shown as %q", file, v, got)
			}
			// A push that adds the line asks for it.
			if fs := e.ScanFile(file, strings.ReplaceAll(text, "V", v), ProfileDefault); len(fs) != 1 || fs[0].Value != v {
				t.Errorf("%s: of %q is found %v", file, v, fs)
			}
		}
	}
	for file, text := range map[string]string{
		// In code, and where nothing says what it is, that is a variable.
		"db.py": "connect(password=userPassword)\n", "Db.kt": "password = settings.password\n", "notes.md": "password: sunshineState\n",
		// In settings a reference has its signs, a name of the same words is what it is
		// of, and under another name such a word says what is meant.
		"a.properties": "db.password=${db.pass}\n", "values.yaml": "password: dbPassword\npasswordKey: rootPassword\nkind: tokenRequest\n",
		"app.ini": "[db]\nuser=billingApp\npassword=billingApp\ntoken_type=bearerToken\n",
		// A key's name before the name of a file (n8n-io/n8n).
		"promotionApplyCheck.generated.yml": "credential: promotionMissingCredentialBinding.generated.yml\n",
	} {
		if got, fs := shownFile(t, file, text), e.ScanFile(file, text, ProfileDefault); got != text || len(fs) > 0 {
			t.Errorf("%s: %q is shown as %q, and found is %v", file, text, got, fs)
		}
	}
}

// shownFile returns what a fresh engine shows of text, the content of the file
// name, with <type> for a marker.
func shownFile(t *testing.T, name, text string) string {
	t.Helper()
	e, _ := newEngine(t, Config{})
	res, err := e.RedactFile(name, text, ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	return markerTypeRE.ReplaceAllString(standin.Markers(e.store, res.Text), "<$1>")
}

var markerTypeRE = regexp.MustCompile(`__redacted_([a-z]+)_[0-9a-f]+__`)

// What code gives to such a name is a name in it, and noted as one (Origin.Guess):
// no other file makes a marker of it. A word is noted as it stands in the code.
func TestCodeBehindANameInOtherLanguages(t *testing.T) {
	e, _ := newEngine(t, Config{})
	res, err := e.RedactFile("a.go", "package a\n\nvar şifre = beklenen\nvar mdp = kullanici_kaydi\n", ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := (map[string]marker.Type{"beklenen": marker.Password}); !maps.Equal(res.Names, want) {
		t.Errorf("the names are %v, want %v", res.Names, want)
	}
	// Lines of a file that is only looked at (ScanFile), in a form that says something in code alone.
	value := testkit.Entropy(20, 9790)
	text := "    posta.setParola(\"" + value + "\");\n"
	fs := e.ScanFile("Posta.java", text, ProfileDefault)
	if len(e.Scan(text, ProfileDefault)) > 0 || !slices.ContainsFunc(fs, func(f Finding) bool { return f.Value == value }) {
		t.Errorf("%s: found is %v", text, fs)
	}
}

// What is found in the text with its names in English is hidden in the text as it
// is: each place in the one has its place in the other.
func TestReadingInEnglish(t *testing.T) {
	pieces := strings.Split("şifre|ŞİFRESİ|mật khẩu|mot de passe|MotDePasse|clé d’API|пароль|密码|パスワード|비밀번호|كلمة المرور|parola|kullanıcı adı|"+
		"：|，|「|\u00a0|\u3000|=|: |\n|\"|İ|ı|ẞ|é|e\u0301|\u0327|😀|\xff|\xc5|a|Z|7|_|.|#", "|")
	random := rand.New(rand.NewSource(7))
	for range 3000 {
		var b strings.Builder
		for range random.Intn(12) {
			b.WriteString(pieces[random.Intn(len(pieces))])
		}
		text := b.String()
		f := fold(text)
		for i := range f.text {
			_, n := utf8.DecodeRuneInString(f.text[i:])
			if at := f.was(i); !strings.HasPrefix(fold(text[at:]).text, f.text[i:i+n]) {
				t.Fatalf("%q: the letter at %d of %q is not at %d", text, i, f.text, at)
			}
		}
		r := inEnglish(text)
		if r == nil {
			continue
		}
		was, is := 0, 0
		for _, at := range append(r.at, [2]span{{len(text), len(text)}, {len(r.text), len(r.text)}}) {
			if text[was:at[0].s] != r.text[is:at[1].s] {
				t.Fatalf("%q reads %q: %q is not %q", text, r.text, text[was:at[0].s], r.text[is:at[1].s])
			}
			for i := is; i < at[1].s; i++ { // what stands between two names
				if got := r.other(1, i, false); got != was+i-is {
					t.Fatalf("%q reads %q: %d is at %d, want %d", text, r.text, i, got, was+i-is)
				}
			}
			for i := at[1].s + 1; i < at[1].e; i++ { // what begins or ends in one has all of it
				if s, e := r.other(1, i, false), r.other(1, i, true); s != at[0].s || e != at[0].e {
					t.Fatalf("%q reads %q: %d is in %d-%d, want %d-%d", text, r.text, i, s, e, at[0].s, at[0].e)
				}
			}
			was, is = at[0].e, at[1].e
		}
	}
}

// A text with nothing but names is read in time that grows with its size.
func TestNamesAreReadInTime(t *testing.T) {
	for name, line := range map[string]string{
		"names": "şifre mật khẩu 密码 ", "names with values": "şifre: gizli değil\n", "without an end": "şifreşifre", "parola": "parola ", "numbers": "1şifre2",
		"parts of names": "mot de mots de passe ", "accents": "s\u0327\u0327ifre",
	} {
		by := testkit.Growth(64<<10, testkit.MostGrowth, func(size int) func() {
			text := strings.Repeat(line, size/len(line)+1)
			return func() { inEnglish(text) }
		})
		if by >= testkit.MostGrowth {
			t.Errorf("%s: four times as much takes %.0f times as long", name, by)
		}
	}
}
