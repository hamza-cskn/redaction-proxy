package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A random secret under a secret-like key is caught whatever its shape. A
// random string that starts in lower case and has an upper-case letter
// before its first digit looks like a camelCase identifier; the code filter
// must not take it for one.
func TestRandomSecretsInAssignments(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	missed, limit := 0, 0
	for seed := uint64(1); seed <= 300; seed++ {
		for _, n := range []int{20, 32, 40} {
			v := testkit.Entropy(n, seed)
			for _, line := range []string{"aws_secret_access_key = " + v, "client_secret: " + v, "api_token = " + v, "[default]\naws_secret_access_key = " + v} {
				for _, p := range []Profile{ProfileDefault, ProfileSecretHeavy} {
					res, err := eng.Redact(line+"\n", p, store.Origin{Source: store.SourceSandbox, InSandbox: true})
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(res.Text, v) {
						continue
					}
					// Known limit (§10.4): in general text, a value that reads
					// as a camelCase identifier is taken for one.
					if p == ProfileDefault && camelIdentifier(v) {
						limit++
						continue
					}
					missed++
					if missed <= 5 {
						t.Errorf("missed %q (profile %d)", line, p)
					}
				}
			}
		}
	}
	if missed > 0 {
		t.Fatalf("%d of %d random secrets missed", missed, 300*3*4*2)
	}
	t.Logf("%d values in identifier shape kept in general text (known limit)", limit)
}

// So in a file that says by its name that nothing in it is code: what stands behind
// a colon in YAML is a string, with quotes or without. A password of letters alone,
// as many generators make them, has the shape of a name of the code's often, but
// its parts read as no text.
func TestPasswordOfLettersInSettings(t *testing.T) {
	const n = 300
	for _, c := range []struct {
		line string
		gap  testkit.Gap
	}{
		{"password: V\n", testkit.Works},
		{"password: \"V\"\n", testkit.Works},
		{"db_şifresi: V\n", testkit.Works},
	} {
		eng, _ := newEngine(t, Config{})
		shown := 0
		for seed := range uint64(n) {
			v := strings.Map(func(r rune) rune { // Entropy has digits too
				if r >= '0' && r <= '9' {
					return r - '0' + 'k'
				}
				return r
			}, testkit.Entropy(16, 73000+seed))
			res, err := eng.RedactFile("config.yml", strings.Replace(c.line, "V", v, 1), ProfileDefault, store.Origin{Source: store.SourceFile, Ref: "config.yml"})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(res.Text, v) {
				shown++
			}
		}
		testkit.Check(t, c.gap, shown == 0, "%q: %d of %d random passwords are shown", c.line, shown, n)
	}
}

// Identifiers in code stay: they name a secret, they aren't one.
func TestIdentifiersInAssignmentsKept(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	for _, line := range []string{
		"token = authTokenValue", "apiKey = configuredApiKey", "client_secret = loadClientSecret",
		"password = userPassword", "auth = requestAuthHeader", "api_key = getKeyFromVault",
	} {
		res, err := eng.Redact(line+"\n", ProfileDefault, store.Origin{Source: store.SourceSandbox, InSandbox: true})
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != line+"\n" {
			t.Errorf("%q redacted to %q", line, res.Text)
		}
	}
}

func TestCamelIdentifier(t *testing.T) {
	for _, v := range []string{"authTokenValue", "configuredApiKey", "opaqueValue123", "getHTTPResponse", "parseURLForUser",
		"userPassword", "loadClientSecret", "myKeyV2", "requestAuthHeader"} {
		if !camelIdentifier(v) {
			t.Errorf("%q not taken for an identifier", v)
		}
	}
	for _, v := range []string{"wNB1f2j0ZhGTbAIjXQR6", "yaC5CN60BQqpAGHWZHgfdo7s7DJ7ilGXHhyuuveC", "abNBfjZhGTbAIjXQR",
		"hunter2", "token", "aB", "aBcD", "get_value", "xQ", "value", "abc123def", "myKeyV", "aBcDeF2",
		"AuthTokenValue"} {
		if camelIdentifier(v) {
			t.Errorf("%q taken for an identifier", v)
		}
	}
}

// In secret-heavy output, YAML-style "key: value" needs the space after the
// colon, so a bare URL isn't read as "https: //…".
func TestSecretHeavyURLLine(t *testing.T) {
	eng, _ := newEngine(t, Config{})
	in := "https://docs.example.com/getting-started-with-the-cli\n"
	res, err := eng.Redact(in, ProfileSecretHeavy, store.Origin{Source: store.SourceSandbox, InSandbox: true})
	if err != nil || res.Text != in {
		t.Fatalf("%q -> %q (%v)", in, res.Text, err)
	}
}

// A value that says what its own name says is no secret: it is what a key or a way to
// log in is called elsewhere. Hidden, "basic-auth" was a marker in the code that asks
// for it too.
func TestValueLikeItsName(t *testing.T) {
	for _, line := range []string{
		"    BASIC_AUTH = \"basic-auth\"\n        auth_methods={\"basic-auth\", \"macaroon\"},\n", // pypi/warehouse
		"API_KEY = \"api-key\"\n", "const kApiKey = 'k_api_key';\n", "BearerToken: \"bearer_token\",\n", "SESSION_ID = 'sessionId'\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
	secret := testkit.Entropy(24, 81)
	for _, line := range []string{"BASIC_AUTH = \"basic-" + secret + "\"\n", "API_KEY = \"" + secret + "\"\n", "API_KEY = \"api-key-" + secret + "\"\n"} {
		testkit.AssertNoLeak(t, redactAll(t, ProfileDefault, line)[0], line[:9], secret)
	}
	for _, line := range []string{"DB_PASSWORD=db-password", "BASIC_AUTH=basic-auth"} { // a secret file's name says it
		if got := redactEnv(t, line); strings.Contains(got, "basic-auth") || strings.Contains(got, "db-password") {
			t.Errorf("%s is shown in a secret file: %q", line, got)
		}
	}
}

// A name that says what is done to a key has a choice for a value, one of the words that
// the program knows. As a marker it was none of them.
func TestChoiceUnderWhatIsDone(t *testing.T) {
	for _, line := range []string{
		"\tcreateCredential: 'require_approval',\n\tdeleteCredential: 'require_approval',\n", // n8n-io/n8n, packages/@n8n/api-types/src/schemas/instance-ai.schema.ts
		"rotate_api_key: \"always_ask\"\n", "  \"revokeToken\": \"needs-review\",\n", "DELETE_TOKEN = \"never_allow\"\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
	// A password is set and changed under such names too, and a key is no choice.
	secret, words := testkit.Entropy(24, 82), "granite"+"_"+"wombats"
	for _, line := range []string{
		"createCredential: '" + secret + "',\n", "use_api_key: \"" + secret + "\"\n", "getToken: '" + words + "_4817',\n",
		"resetPassword: '" + words + "',\n", "credential: '" + words + "',\n", "apiCredential: '" + words + "',\n", "getaway_token: '" + words + "',\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got == line {
			t.Errorf("%q is shown", line)
		}
	}
	if got := redactEnv(t, "USE_API_KEY="+words); strings.Contains(got, words) {
		t.Errorf("words under a key's name are shown in a secret file: %q", got)
	}
}

// A field that shows a password has the type text, and a test that doesn't pass fails.
func TestNoPasswordInCode(t *testing.T) {
	for _, line := range []string{
		"\t\t\toutcome: score.pass ? 'pass' : 'fail',\n", // n8n-io/n8n, packages/cli/src/modules/agent-evals/agent-eval-judge.ts
		"const status = r.errored ? 'error' : r.pass ? 'PASS' : 'FAIL';\n",
		"  return <input type={hidden ? \"password\" : \"text\"} />;\n",
	} {
		e, _ := newEngine(t, Config{})
		if got := shownIn(t, e, "judge.tsx", line); got != line {
			t.Errorf("%q became %q", line, got)
		}
	}
	for name, text := range map[string]string{"judge.tsx": "const o = prod ? 'pass' : 'wombats';\n", ".env": "DB_PASSWORD=fail\n"} {
		e, _ := newEngine(t, Config{})
		if got := shownIn(t, e, name, text); got == text {
			t.Errorf("%s: %q is shown", name, text)
		}
	}
}

// What a tool, a token's use or a page is called has the words of its name in code, and
// some more. As a marker it was another one than where the program asks for it.
func TestLongerNameIsNoKey(t *testing.T) {
	names := []string{
		"\tmcpApiKey: 'mcp-server-api',\n", // n8n-io/n8n, packages/@n8n/backend-services/src/services/token-purposes.ts
		"\tASK_CREDENTIAL: 'agent_builder_ask_credential',\n\tASK_EMBEDDING_CREDENTIAL: 'agent_builder_ask_embedding_credential',\n", // packages/@n8n/api-types/src/builder-tool-names.ts
		"\tAPPLY_WORKFLOW_CREDENTIALS: 'workflow_builder_apply_workflow_credentials',\n",
		// packages/nodes-base/nodes/Microsoft/SharePoint/transport/index.ts, and how somebody logs in
		"export const SERVICE_PRINCIPAL_AUTH = 'microsoftEntraServicePrincipalApi';\n",
		"\treturn selected === SERVICE_PRINCIPAL_AUTH ? SERVICE_PRINCIPAL_AUTH : 'microsoftOAuth2Api';\n",
	}
	for _, line := range names {
		e, _ := newEngine(t, Config{})
		if got := shownIn(t, e, "names.ts", line); got != line {
			t.Errorf("%q became %q", line, got)
		}
		v := strings.Split(line, "'")[1]
		e, _ = newEngine(t, Config{Paranoid: true})
		if got := shownIn(t, e, "names.ts", line); strings.Contains(got, v) {
			t.Errorf("paranoid shows %q", got)
		}
	}
	// Other words are a passphrase, and one that nobody can read is a key. A password can
	// have its name's words.
	secret, words := testkit.Entropy(20, 83), "granite"+"_"+"wombats"
	for _, line := range []string{
		"mcpApiKey: 'mcp-api-" + strings.ToLower(secret) + "',\n", "mcpApiKey: 'mcp-api-xkqjavbtzr',\n", "mcpApiKey: '" + words + "_api',\n",
		"apiKey: 'api-" + words + "',\n", "adminLoginPassword: 'admin-login-wombats',\n",
		"EncryptionKey: 'a_not_so_secure_encryption_key',\n", // authelia/authelia, internal/suites/const.go
		"EncryptionKey: 'aNotSoSecureEncryptionKey',\n",
		"SERVICE_AUTH: 'service" + secret + "OAuth2',\n", "SERVICE_AUTH: '" + words + "OAuth2" + secret + "',\n", "clientSecret: 'microsoftOAuth2Api',\n",
		"return dev ? servicePrincipalAuth : 'graniteWombatsMarch';\n",
	} {
		e, _ := newEngine(t, Config{})
		if got := shownIn(t, e, "names.ts", line); got == line {
			t.Errorf("%q is shown", line)
		}
	}
	// In a file of settings a name is no name of the code's.
	if got := redactAll(t, ProfileDefault, "mcpApiKey: 'mcp-server-api'\n")[0]; strings.Contains(got, "mcp-server-api") {
		t.Errorf("shown in settings: %q", got)
	}
	if got := redactEnv(t, "MCP_API_KEY=mcp-server-api"); strings.Contains(got, "mcp-server-api") {
		t.Errorf("a secret file's name says it: %q", got)
	}
}

// shownInCode tests that names.ts has every line as it is, and that paranoid mode and a file of
// settings go on hiding the value of each, its last string.
func shownInCode(t *testing.T, lines []string) {
	t.Helper()
	for _, text := range lines {
		e, _ := newEngine(t, Config{})
		if got := shownIn(t, e, "names.ts", text); got != text {
			t.Errorf("%q became %q", text, got)
		}
		e, _ = newEngine(t, Config{Paranoid: true})
		if got := shownIn(t, e, "names.ts", text); got == text {
			t.Errorf("paranoid shows %q", text)
		}
		if got := redactAll(t, ProfileDefault, text)[0]; got == text {
			t.Errorf("shown in settings: %q", text)
		}
	}
}

// hiddenInCode tests that names.ts has none of the lines as it is.
func hiddenInCode(t *testing.T, lines []string) {
	t.Helper()
	for _, text := range lines {
		e, _ := newEngine(t, Config{})
		if got := shownIn(t, e, "names.ts", text); got == text {
			t.Errorf("%q is shown", text)
		}
	}
}

// A value that says "credential" is the code's name for one, as one that says "token" is. As a
// marker it was no member of its type any more, and the program didn't build.
func TestCredentialsNameIsNoKey(t *testing.T) {
	shownInCode(t, []string{
		"const RESOURCE_TYPES = {\n\tfolders: 'folder',\n\tcredentials: 'credential',\n} as const;\n", // n8n-io/n8n, packages/cli/src/modules/promotions.ee/promotion-preview.ts
		"\tcredentials: 'credentials_entity',\n",                                                      // packages/@n8n/db, CreateChatHubTables
		"\tmissing_credential: 'agents.builder.validation.issue.missingCredential' as BaseTextKey,\n", // packages/frontend/editor-ui
		"export const NO_CREDENTIAL = 'Credential not found';\n",
	})
	secret := testkit.Entropy(20, 87)
	hiddenInCode(t, []string{
		"const credential = 'credential-" + secret + "';\n", "const credential = 'credential_4817_wombats';\n",
		"const credential = 'granite-wombats';\n", "const password = 'my-credential-wombats';\n",
	})
	if got := redactEnv(t, "SERVICE_CREDENTIAL=wombats-credential"); strings.Contains(got, "wombats") {
		t.Errorf("shown in a secret file: %q", got)
	}
}

// The type of a list says that its values are names, whatever their keys are called.
func TestValueOfANamedTypeIsNoKey(t *testing.T) {
	shownInCode(t, []string{
		// n8n-io/n8n, packages/cli/src/modules/mcp/mcp-server-middleware.service.ts
		"const REASONS: Partial<Record<RefusalReason, AuthFailureReason>> = {\n\t'no-credential': 'missing_authorization_header',\n\t'malformed-credential': 'invalid_bearer_format',\n};\n",
		// packages/modules/promotions/frontend/src/promotionPreview.tree.ts
		"const ICONS: Record<ResourceType, IconName> = {\n\tfolder: 'folder',\n\tcredential: 'key-round',\n};\n",
		// packages/frontend/editor-ui, AgentChannelWebhookAuth.vue
		"const LABELS: Record<Kind, BaseTextKey> = {\n\tjwtAuth: 'agents.channels.webhook.authentication.jwtAuth',\n};\n",
		// packages/@n8n/nodes-langchain/nodes/llms/LmChatAzureOpenAi/types.ts
		"export const enum AuthenticationType {\n\tApiKey = 'azureOpenAiApi',\n}\n",
	})
	secret, words := testkit.Entropy(20, 88), "granite"+"-"+"wombats"
	hiddenInCode(t, []string{
		"const KEYS: Record<Stage, string> = {\n\tapiKey: '" + words + "',\n};\n",
		"const KEYS: Record<Stage, ApiKey> = {\n\tapiKey: '" + words + "',\n};\n",
		"const ICONS: Record<ResourceType, IconName> = {\n\tcredential: '" + secret + "',\n};\n",
		"const ICONS: Record<ResourceType, IconName> = {\n\tcredential: 'wombats-4817',\n};\n",
		"const ICONS: Record<ResourceType, IconName> = {\n\tpassword: '" + words + "',\n};\n",
		"const ICONS: Record<ResourceType, IconName> = { a: 'b' };\nconst apiKey = '" + words + "';\n",
		"enum TestSecrets {\n\tApiKey = '" + words + "',\n}\n",
		"enum Kind { A = 'a' }\nconst config = { apiKey: '" + words + "' };\n",
	})
}

// A type's name is no key: danny-avila/LibreChat has a color there that other lines have too, and
// as a marker it was no member of the type.
func TestTypesLiteralIsNoKey(t *testing.T) {
	shownInCode(t, []string{
		"export type RenamedThemeColorToken = 'rgb-category-icon';\n", // packages/data-provider/src/theme.ts
	})
	hiddenInCode(t, []string{
		"export type ApiKey = '" + testkit.Entropy(20, 89) + "';\n", "export type ApiKey = 'wombats-4817';\n",
		"export const themeColorToken = 'rgb-category-icon';\n", "type AdminPassword = 'granite-wombats';\n",
	})
}

// The first of two strings that a condition chooses from is no name of the second.
func TestConditionsStringIsNoName(t *testing.T) {
	shownInCode(t, []string{
		"return requiresOAuth ? 'com_nav_mcp_status_needs_auth' : 'com_nav_mcp_status_disconnected';\n", // danny-avila/LibreChat, client/src/components/MCP/mcpServerUtils.ts
		"const error = token ? 'invalid_auth' : 'not_authed';\n",                                        // n8n-io/n8n, packages/@n8n/ai-gym-ts/src/providers/slack/service.ts
	})
	secret, words := testkit.Entropy(20, 90), "granite"+"-"+"wombats"
	hiddenInCode(t, []string{
		"return dev ? 'test_token' : '" + secret + "';\n", "return dev ? 'test_token' : 'wombats-4817';\n",
		"return dev ? 'my_password' : '" + words + "';\n", "return { 'api_token': '" + words + "' };\n",
	})
}

// A shorter name of the same thing is no key.
func TestEndOfTheNameIsNoKey(t *testing.T) {
	shownInCode(t, []string{
		"\thttpMultipleHeadersAuth: 'multipleHeadersAuth',\n", // n8n-io/n8n, packages/frontend/editor-ui, useMcpServerAdapter.ts
	})
	hiddenInCode(t, []string{
		"\tmultipleHeadersAuth: 'granite-wombats',\n", "\tmultipleHeadersAuth: 'headers-auth-" + testkit.Entropy(20, 91) + "',\n",
		"\tadminLoginPass: 'login-pass',\n",
	})
}

// A pattern that finds a key's header has none in it, and with a marker in it the file is no
// JavaScript any more.
func TestHeadersPatternIsNoKey(t *testing.T) {
	for _, text := range []string{
		"const p = /\\b(api-key:\\s+)[^\\s\"']+/i;\n", // danny-avila/LibreChat, packages/api/src/protection/detectors/pattern.ts
		"const p = /x-api-key:\\s*([A-Za-z0-9_-]{20,})/i;\n",
	} {
		for _, paranoid := range []bool{false, true} { // no character of a key is in it
			e, _ := newEngine(t, Config{Paranoid: paranoid})
			if got := shownIn(t, e, "names.ts", text); got != text {
				t.Errorf("paranoid %v: %q became %q", paranoid, text, got)
			}
		}
	}
	secret := testkit.Entropy(20, 92)
	hiddenInCode(t, []string{
		"const p = /x-api-key:\\s+" + secret + "/i;\n", "const p = /x-api-key:\\s*(" + secret + ")/i;\n",
		"const p = /x-api-key:\\s*[" + secret + "]/i;\n", "const h = 'x-api-key: " + secret + "';\n",
	})
}

// What a key is for stands behind its name in a program's comments, and in what a user
// reads. One such line made the words a known value, and the menu's text in the
// database's file a marker that was too long for its column.
func TestWordsInAnotherScriptAreNoKey(t *testing.T) {
	for _, line := range []string{
		"        :param signing_key: 签名密钥\n", // insistence/RuoYi-FastAPI, module_identity/service/session_service.py
		"const text = { apiKey: '缓存列表管理', refreshToken: \"токен обновления\" };\n",
	} {
		if got := redactAll(t, ProfileDefault, line)[0]; got != line {
			t.Errorf("%q became %q", line, got)
		}
		e, _ := newEngine(t, Config{Paranoid: true})
		if got := shownIn(t, e, "a.txt", line); got == line {
			t.Errorf("paranoid shows %q", line)
		}
	}
	// A password can be such words, and a key has other signs.
	for _, line := range []string{"password: '缓存列表管理'\n", "db_password = \"гранитный вомбат\"\n", "api_key: '" + testkit.Entropy(20, 85) + "密钥'\n"} {
		if got := redactAll(t, ProfileDefault, line)[0]; got == line {
			t.Errorf("%q is shown", line)
		}
	}
	if got := redactEnv(t, "API_KEY=缓存列表管理"); strings.Contains(got, "缓存列表管理") {
		t.Errorf("shown in a secret file: %q", got)
	}
}
