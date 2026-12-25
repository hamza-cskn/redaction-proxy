package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// projected returns what a file with text is to its reader.
func projected(t *testing.T, file, text string) string {
	t.Helper()
	e, _ := newEngine(t, Config{})
	res, err := e.RedactFile(file, text, ProfileDefault, store.Origin{Source: store.SourceFile, Ref: file})
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

// inFile is a line or more of a file, with PW where its secret stands.
type inFile struct {
	gap        testkit.Gap
	file, text string
}

// expectHidden wants every secret in the place of PW to be hidden.
func expectHidden(t *testing.T, cases []inFile, secrets ...string) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.file+" "+strings.ReplaceAll(tc.text, "/", ""), func(t *testing.T) {
			leaked := ""
			for _, pw := range secrets {
				if text := projected(t, tc.file, strings.ReplaceAll(tc.text, "PW", pw)+"\n"); strings.Contains(text, pw) {
					leaked = text
				}
			}
			testkit.Check(t, tc.gap, leaked == "", "the secret is in %q", leaked)
		})
	}
}

// expectReadable wants the lines to stay as they are.
func expectReadable(t *testing.T, cases []inFile) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.file+" "+strings.ReplaceAll(tc.text, "/", ""), func(t *testing.T) {
			text := projected(t, tc.file, tc.text+"\n")
			testkit.Check(t, tc.gap, text == tc.text+"\n", "text changed to %q", text)
		})
	}
}

// A secret's name and its value are two members of one object, in either order
// and with others between them. A password may be words, and so may a key in a
// file of settings.
func TestNameAndValueInOneObject(t *testing.T) {
	random, words := testkit.Entropy(24, 1901), "Zeytin"+"-Kapi-"+"4817"
	expectHidden(t, []inFile{
		// Terraform.
		{"", "main.tf", "resource \"helm_release\" \"db\" {\n  set {\n    name  = \"auth.password\"\n    value = \"PW\"\n  }\n}"},
		{"", "main.tf", "environment {\n  value = \"PW\"\n  name  = \"DB_PASSWORD\"\n}"},
		{"", "main.tf", `environment = [{ name = "DB_PASSWORD", value = "PW" }]`},
		{"", "main.tf", "resource \"aws_ssm_parameter\" \"db\" {\n  name  = \"/prod/db_password\"\n  type  = \"SecureString\"\n  value = \"PW\"\n}"},
		{"", "main.tf", "container_definitions = jsonencode([{\n  environment = [\n    { \"name\" : \"DB_PASSWORD\", \"value\" : \"PW\" },\n  ]\n}])"},
		{"", "variables.tf", "variable \"db_password\" {\n  type    = string\n  default = \"PW\"\n}"},
		{"", "variables.tf", `variable "db_password" { default = "PW" }`},
		{"", "main.tf", `{ name = "db_password", value = sensitive("PW") }`},
		{"", "main.tf", "resource \"aws_secretsmanager_secret_version\" \"db\" {\n  secret_string = \"PW\"\n}"}, // hashicorp/terraform-provider-aws
		// YAML.
		{"", "deploy.yaml", "env:\n  - name: DB_PASSWORD\n    value: PW"},
		{"", "deploy.yaml", "env:\n  - value: PW\n    name: DB_PASSWORD"},
		{"", "deploy.yaml", "env:\n  - {name: DB_PASSWORD, value: PW}"},
		{"", "deploy.yaml", `env: [{value: "PW", name: DB_PASSWORD}]`},
		{"", "deploy.yaml", "env:\n  - \"name\": \"DB_PASSWORD\"\n    \"value\": \"PW\""},
		{"", "deploy.yaml", "env:\n  - name: DB_PASSWORD\n    value: >-\n      PW"},
		{"", "deploy.yaml", "env:\n    - name: DB_PASSWORD\n    value: PW"}, // moved, but not all of it
		{"", "stack.yaml", "    Type: AWS::SSM::Parameter\n    Properties:\n      Name: /prod/db_password\n      Type: String\n      Value: PW"},
		{"", "deploy.yaml", "env: [{name: /prod/db_password, value: PW}]"}, {"", "deploy.yaml", "- name: DB_PASSWORD\n  value: 'it's PW'"},
		// A name of more words, as a password manager writes it.
		{"", "vault.json", `{"items": [{"name": "db", "fields": [{"name": "Database password", "value": "PW", "type": 1}]}]}`},
		{"", "vault.json", `{"label": "Admin password ", "type": "CONCEALED", "value": "PW"}`}, {"", "notes.yaml", "- name: \"Database password\"\n  value: PW"},
		{testkit.Leak, "notes.yaml", "- name: Database password\n  value: PW"}, // its first word is read alone
		{"", "vars.yaml", "vars:\n  - key: DB_PASSWORD\n    description: the password of the database\n    secret: true\n    value: PW"},
		{"", "values.yaml", "password:\n  value: PW"},
		{"", "action.yml", "inputs:\n  password:\n    description: the password\n    default: PW"},
		{"", "stack.yaml", "Parameters:\n  DBPassword:\n    Type: String\n    Default: PW"},
		{"", "params.yaml", "- ParameterKey: DBPassword\n  ParameterValue: PW"},
		{"", "deploy.yaml", "# env:\n#   - name: DB_PASSWORD\n#     value: PW"},
		// A line of git's, new or old.
		{"", "a.diff", "@@ -1,3 +1,3 @@\n env:\n-  - name: DB_PASSWORD\n-    value: PW\n+  - name: DB_HOST\n+    value: db"},
		{"", "a.diff", "diff --git a/d.yaml b/d.yaml\n@@ -1,2 +1,3 @@\n   - name: DB_PASSWORD\n+    value: PW"},
		{"", "a.diff", "@@ -1 +1 @@\n-args: []\n+args:\n+  - --admin-password\n+  - PW\n+password: |\n+  PW\n+ENV DB_PASSWORD PW"},
		// JSON, as a document and a part of one.
		{"", "task.json", `{"environment": [{"name": "DB_PASSWORD", "value": "PW"}]}`},
		{"", "task.json", "{\n  \"environment\": [\n    {\n      \"value\": \"PW\",\n      \"name\": \"DB_PASSWORD\"\n    }\n  ]\n}"},
		{"", "dev.postman_environment.json", `{"values": [{"key": "api_key", "value": "PW", "enabled": true}]}`},
		{"", "api.postman_collection.json", `{"auth": {"type": "basic", "basic": [{"key": "password", "value": "PW", "type": "string"}]}}`},
		{"", "deploy.parameters.json", `{"parameters": {"adminPassword": {"value": "PW"}}}`},
		{"", "template.json", `{"parameters": {"adminPassword": {"type": "securestring", "defaultValue": "PW"}}}`},
		{"", "tsconfig.json", "{\n  // for the tests\n  \"env\": [{\"name\": \"DB_PASSWORD\", \"value\": \"PW\"}],\n}"},
		{"", "README.md", "```json\n[{\"name\": \"DB_PASSWORD\", \"value\": \"PW\"}]\n```"},
		{"", "run.sh", `curl -d '{"key": "db_password", "value": "PW"}' https://api.example.com/vars`},
		// An element: its attributes, the one before, or its text.
		{"", "web.config", `<add key="ApiKey" value="PW" />`}, {"", "web.config", `<add value="PW" key="DbPassword" />`},
		{"", "beans.xml", "<property\n    name=\"password\"\n    value=\"PW\"/>"},
		{"", "hive-site.xml", "<property>\n  <name>javax.jdo.option.ConnectionPassword</name>\n  <value>PW</value>\n</property>"},
		{"", "a.xml", `<entry key="db.password">PW</entry>`}, {"", "app.config", "<setting name=\"DbPassword\" serializeAs=\"String\">\n  <value>PW</value>\n</setting>"},
		{"", "Info.plist", "<key>SMTPPassword</key>\n<string>PW</string>"}, // authelia/authelia
		// Other settings.
		{"", "config.toml", "[[env]]\nname = \"DB_PASSWORD\"\nvalue = \"PW\""}, {"", "fnox.toml", `DB_PASSWORD = { value = "PW" }`},
		{"", "a.ini", "[param]\nname = DB_PASSWORD\nvalue = PW"},
		// Source.
		{"", "a.js", `const vars = [{ name: 'DB_PASSWORD', value: 'PW' }];`}, {"", "a.ts", "const v = {\n  value: `PW`,\n  key: 'dbPassword',\n};"},
		{"", "a.py", `env = [{"name": "DB_PASSWORD", "value": "PW"}]`}, {"", "a.py", `password: str = Field(default="PW", min_length=8)`}, // fastapi-best-architecture
		{"", "a.py", `dict(name="DB_PASSWORD", value="PW")`}, {"", "cli.py", `db_password = Prompt.ask('Password', password=True, default='PW')`},
		{"", "a.go", `env := []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "PW"}}`},
		{"", "a.go", `{Name: aws.String("DB_PASSWORD"), Value: aws.String("PW")},`},
		{"", "A.cs", `new Setting { Name = "DbPassword", Value = "PW" }`}, {"", "a.php", `['name' => 'DB_PASSWORD', 'value' => 'PW'],`},
		{"", "a.rb", `{ name: "DB_PASSWORD", value: "PW" }`}, {"", "Jenkinsfile", `string(name: 'DB_PASSWORD', value: 'PW')`},
		{"", "QuestDb.credentials.ts", "{\n\tdisplayName: 'Password',\n\tname: 'password',\n\ttype: 'string',\n\ttypeOptions: {\n\t\tpassword: true,\n\t},\n\tdefault: 'PW',\n}"}, // n8n-io/n8n
	}, random, words)

	// Words with a slash are where a key is kept (TestPairWithoutASecret), a
	// password they can be.
	expectHidden(t, []inFile{
		{"", "deploy.yaml", "- name: DB_PASSWORD\n  value: PW"}, {"", "a.json", `{"name": "password", "value": "PW"}`}, {"", "web.config", `<add key="DbPassword" value="PW"/>`},
	}, "correct"+"/"+"horse")

	// Under the name of a key or a token words in source are a name (see
	// formValue), and so they are in most cookies. A name of more words is a
	// form's label, with a random value a secret's all the same.
	expectHidden(t, []inFile{
		{"", "a.ts", `parameters: [{ name: 'api_key', value: 'PW' }],`}, {"", "a.ts", `{ name: 'Authorization', value: 'Bearer PW' }`}, // n8n-io/n8n
		{"", "CopyInput.stories.ts", "Default.args = {\n\tlabel: 'API key',\n\tvalue: 'PW',\n};"}, // n8n-io/n8n
		{"", "bikes.yaml", "- name: app_key\n  value: PW"},                                        // holoviz/lumen
		{"", "a.har", `{"headers": [{"name": "Authorization", "value": "Bearer PW"}]}`}, {"", "a.har", `{"headers": [{"name": "Cookie", "value": "sid=PW; theme=dark"}]}`},
		{"", "a.yaml", "headers:\n  - name: Authorization\n    value: Bearer PW"}, {"", "h.json", `{"Cookie": "session=PW"}`},
		{"", "github.html", "<!-- '\"` --><form id=\"f\"><input type=\"hidden\" data-csrf=\"true\" name=\"authenticity_token\" value=\"PW\" />"}, // miniflux/v2
		{"", "spider.py", `headers = {"Cookie": "PHPSESSID=PW"}`},                                                                                // alltheplaces/alltheplaces
		{"", "cassette.json", `{"response": {"headers": {"set-cookie": "_cfuvid=PW; path=/; HttpOnly"}}}`},
	}, random)

	expectHidden(t, []inFile{
		// Known gaps: two strings side by side with nothing that says what they
		// are. In 226 projects 504 such places, nearly all of them names and
		// the passwords of tests. Four have a random value, three of them in a
		// setting's call, which is read (WithEnvironment, SetDefault).
		{testkit.Leak, "A.cs", `var c = new Dictionary<string, string> { { "DbPassword", "PW" } };`},
		{testkit.Leak, "a.kt", `mapOf("DB_PASSWORD" to "PW")`}, {testkit.Leak, "a.rs", `vec![("DB_PASSWORD", "PW")]`},
		{testkit.Leak, "a.sql", `INSERT INTO settings (name, value) VALUES ('smtp_password', 'PW');`},
	}, random, words)
}

// However much stands between the two, they are in one object: a long description, with
// lines of its own that may start at the left, or objects inside.
func TestNameFarFromItsValue(t *testing.T) {
	random, words := testkit.Entropy(24, 1903), "Zeytin"+"-Kapi-"+"4817"
	text := strings.TrimSpace(strings.Repeat("of the shop ", 6000)) // 72 KB
	lines := func(indent string) string {
		return strings.Repeat(indent+"Of the shop, and its jobs (all of them).\n", 200)
	}
	objects := strings.TrimSuffix(strings.Repeat(`{"name": "a", "value": "b", "of": [1, 2]}, `, 200), ", ")
	items := strings.Repeat("    - name: a\n      value: b\n", 200)
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	for _, format := range []inFile{
		{"", "a.json", `{"name": "DB_PASSWORD", "description": "TEXT", "value": "PW"}`}, {"", "a.json", `{"value": "PW", "description": "TEXT", "name": "DB_PASSWORD"}`},
		{"", "a.json", `{"name": "DB_PASSWORD", "of": [OBJECTS], "value": "PW"}`}, {"", "a.json", `{"value": "PW", "of": [OBJECTS], "name": "DB_PASSWORD"}`},
		{"", "a.json", `{"password": {"of": [OBJECTS], "description": "TEXT", "value": "PW"}}`}, {"", "a.json", `{"name": "DB_PASSWORD", "of": DEEP, "value": "PW"}`},
		{"", "a.yaml", "- name: DB_PASSWORD\n  description: TEXT\n  value: PW"}, {"", "a.yaml", "- value: PW\n  description: TEXT\n  name: DB_PASSWORD"},
		{"", "a.yaml", "- name: DB_PASSWORD\n  description: |\nLINES4  value: PW"}, {"", "a.yaml", "password:\n  description: >-\nLINES4  default: PW"},
		{"", "a.yaml", "- name: DB_PASSWORD\n  of:\nITEMS  value: PW"}, {"", "a.yaml", "- value: PW\n  of:\nITEMS  name: DB_PASSWORD"}, {"", "a.yaml", "- {name: DB_PASSWORD, description: TEXT, value: PW}"},
		{"", "a.tf", "variable \"db_password\" {\n  description = \"TEXT\"\n  default     = \"PW\"\n}"}, {"", "a.tf", "set {\n  value = \"PW\"\n  of = [OBJECTS]\n  name = \"db.password\"\n}"},
		{"", "a.tf", "variable \"db_password\" {\n  description = <<EOT\nLINES0EOT\n  default     = \"PW\"\n}"}, {"", "a.tf", "set {\n  value = \"PW\"\n  description = <<-EOT\nLINES4  EOT\n  name = \"db.password\"\n}"},
		{"", "web.config", `<add key="DbPassword" description="TEXT" value="PW"/>`}, {"", "web.config", "<add value=\"PW\"\n     description=\"TEXT\"\n     key=\"DbPassword\"/>"}, {"", "web.config", "  <add key=\"DbPassword\" description=\"\nLINES0\" value=\"PW\"/>"},
		{"", "a.ts", "const a = {\n  name: 'DB_PASSWORD',\n  description: `\nLINES0`,\n  value: 'PW',\n};"}, {"", "a.go", "var a = E{\n\tName: \"DB_PASSWORD\",\n\tDescription: `\nLINES0`,\n\tValue: \"PW\",\n}"},
		{"", "a.py", "a = dict(\n    name=\"DB_PASSWORD\",\n    description=\"\"\"\nLINES0\"\"\",\n    value=\"PW\",\n)"},
		// Elements are a pair only with nothing between them, the name first.
		{testkit.Leak, "a.xml", "<property>\n  <name>db.password</name>\n  <description>of the shop</description>\n  <value>PW</value>\n</property>"},
		{testkit.Leak, "a.xml", "<property>\n  <value>PW</value>\n  <name>db.password</name>\n</property>"},
		{testkit.Leak, "a.ts", `const a = { name: "DB_PASSWORD", of: DEEPER, value: "PW" };`}, // maxOpen
	} {
		filled := strings.NewReplacer("TEXT", text, "LINES0", lines(""), "LINES4", lines("    "), "OBJECTS", objects, "ITEMS", items, "DEEPER", deep(1<<16), "DEEP", deep(5000)).Replace(format.text)
		leaked := ""
		for _, pw := range []string{random, words, "sunshine"} {
			if format.gap != testkit.Works && pw == "sunshine" {
				continue
			}
			if strings.Contains(projected(t, format.file, strings.ReplaceAll(filled, "PW", pw)+"\n"), pw) {
				leaked = pw
			}
		}
		testkit.Check(t, format.gap, leaked == "", "%s: %.120q shows %s", format.file, format.text, leaked)
	}
	// The value of an object inside, or of the next one, is another name's.
	host := "Main" + "-Host-" + "4817"
	for _, format := range []inFile{
		{"", "a.json", `{"name": "DB_PASSWORD", "description": "TEXT", "of": {"value": "HOST"}}`}, {"", "a.json", `[{"name": "DB_PASSWORD", "description": "TEXT"}, {"value": "HOST"}]`},
		{"", "a.yaml", "- name: DB_PASSWORD\n  description: |\nLINES4- value: HOST\n  name: APP_NODE"}, {"", "a.tf", "variable \"db_password\" {\n  description = <<EOT\nLINES0EOT\n}\nvariable \"host\" {\n  default = \"HOST\"\n}"},
		{"", "web.config", `<add key="DbPassword" description="TEXT"/><add value="HOST" key="Peer"/>`},
		// A file of texts, each under its own name.
		{"", "system.json", `{"parameterKey": "Parameter key", "note": "TEXT", "value": "Value", "content": "Content"}`},   // insistence/RuoYi-Vue3-FastAPI
		{"", "translation.json", `{"Key": "Key", "note": "TEXT", "Content": "Contenido"}`},                                 // outline/outline
		{"", "wiki_pages.yml", "en:\n  key:\n    key: Key:key\n    description: TEXT\n    content: Key:content"},           // openstreetmap/openstreetmap-website
		{"", "validation.php", "<?php\nreturn [\n    'key' => 'key',\n    'note' => 'TEXT',\n    'value' => 'value',\n];"}, // monicahq/monica
	} {
		filled := strings.NewReplacer("TEXT", text, "LINES0", lines(""), "LINES4", lines("    "), "HOST", host).Replace(format.text) + "\n"
		if got := projected(t, format.file, filled); got != filled {
			t.Errorf("%s: %.120q is changed", format.file, format.text)
		}
	}
}

// The name can be a path, and longer than any other name: AWS takes 1011 characters.
func TestLongNameOfAPair(t *testing.T) {
	path := strings.Repeat("/shop-eu-west-1/production", 38)
	expectHidden(t, []inFile{
		{"", "parameters.json", `{"Name": "` + path + `/db_password", "Value": "PW"}`}, {"", "parameters.json", `{"Name": "` + strings.Repeat("SHOP_", 60) + `DB_PASSWORD", "Value": "PW"}`},
		{"", "parameters.yaml", "- Name: " + path + "/db_password\n  Value: PW"}, {"", "parameters.yaml", "- Name: arn:aws:ssm:eu-west-1:123456789012:parameter" + path + "/db_password\n  Value: PW"},
		{"", "main.tf", "resource \"aws_ssm_parameter\" \"db\" {\n  name  = \"" + path + "/db_password\"\n  value = \"PW\"\n}"}, {"", "web.config", `<add key="` + path + `/db_password" value="PW"/>`},
	}, testkit.Entropy(24, 1904), "Zeytin"+"-Kapi-"+"4817")
	expectReadable(t, []inFile{
		{"", "parameters.json", `{"Name": "` + path + `/db_host", "Value": "Main-Host-4817"}`}, {"", "parameters.yaml", "- Name: " + path + "/db_password/host\n  Value: Main-Host-4817"},
		{"", "a.json", `{"key": "` + strings.Repeat("If you want to go on, ", 8) + `enter your password", "value": "Main-Host-4817"}`}, // a sentence
	})
}

// The borders of the object count: the value in the next one, or in one inside,
// is another name's.
func TestValueOfTheNextObject(t *testing.T) {
	host := "Main" + "-Host-" + "4817"
	for _, tc := range []inFile{
		{"", "deploy.yaml", "env:\n  - name: DB_PASSWORD\n  - name: APP_NODE\n    value: HOST"},
		{"", "deploy.yaml", "env:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: db\n        key: password\n  - name: APP_NODE\n    value: HOST"},
		{"", "deploy.yaml", "env:\n  - value: HOST\n    name: APP_NODE\n  - name: DB_PASSWORD"},
		{"", "deploy.yaml", "env:\n  - {name: DB_PASSWORD}\n  - {value: HOST, name: APP_NODE}"},
		{"", "deploy.yaml", "env: [{name: DB_PASSWORD}, {value: HOST}]"}, {"", "a.yaml", "- key: app\n  names:\n  - name: DB_PASSWORD\n  value: HOST"},
		{"", "values.yaml", "password:\nhost:\n  value: HOST"}, {"", "values.yaml", "password: null\nvalue: HOST"},
		{"", "openapi.yaml", "- name: password\n  in: query\n  schema:\n    type: string\n    default: HOST"},
		{"", "task.json", `{"environment": [{"name": "DB_PASSWORD"}, {"value": "HOST", "name": "APP_NODE"}]}`},
		{"", "task.json", `{"name": "password", "of": {"value": "HOST"}}`}, {"", "task.json", `{"password": {}, "host": {"value": "HOST"}}`},
		{"", "main.tf", "set {\n  name = \"auth.password\"\n}\nset {\n  value = \"HOST\"\n}"},
		{"", "variables.tf", "variable \"db_password\" {\n  type = string\n}\nvariable \"host\" {\n  default = \"HOST\"\n}"},
		{"", "web.config", `<add key="DbPassword"/><add value="HOST"/>`}, {"", "a.html", `<input name="password"><option value="HOST">`},
		{"", "a.js", `f({ name: 'password' }, { value: 'HOST' });`}, {"", "a.js", `const a = { name: 'password' }; const value = 'HOST';`},
		{"", "a.go", `[]Env{{Name: "DB_PASSWORD"}, {Value: "HOST"}}`}, {"", "a.py", `f(name="password"); g(value="HOST")`},
		{"", "config.toml", "[[env]]\nname = \"DB_PASSWORD\"\n[[env]]\nvalue = \"HOST\""},
		{"", "a.md", "Set name: password (or key: password), then\n\nvalue: HOST"},
	} {
		tc.text = strings.ReplaceAll(tc.text, "HOST", host)
		expectReadable(t, []inFile{tc})
	}
	// Each its own.
	pw := testkit.Entropy(20, 1902)
	for _, tc := range []inFile{
		{"", "deploy.yaml", "env:\n  - name: APP_NODE\n    value: HOST\n  - name: DB_PASSWORD\n    value: PW\n  - name: APP_PEER\n    value: HOST"},
		{"", "task.json", `[{"name": "APP_NODE", "value": "HOST"}, {"value": "PW", "name": "DB_PASSWORD"}, {"value": "HOST", "name": "APP_PEER"}]`},
		{"", "a.js", `x = [{ name: 'node', value: 'HOST' }, { name: 'password', value: 'PW' }, { value: 'HOST', name: 'peer' }];`},
		{"", "web.config", `<add key="Host" value="HOST"/><add key="DbPassword" value="PW"/><add value="HOST" key="Peer"/>`},
	} {
		text := projected(t, tc.file, strings.NewReplacer("HOST", host, "PW", pw).Replace(tc.text)+"\n")
		if strings.Contains(text, pw) || strings.Count(text, host) != 2 {
			t.Errorf("%s: got %q", tc.file, text)
		}
	}
}

// Pairs of real projects under a secret's name that hold none.
func TestPairWithoutASecret(t *testing.T) {
	expectReadable(t, []inFile{
		// A form's label, a translation, an option's name.
		{"", "a.json", `[{"name": "password", "value": "Password"}]`}, {"", "signup.edge", `@form.input({ name: 'password', label: 'Password' })`}, // adocasts/adocasts
		{"", "en.json", `{"key": "Parameter key", "value": "Parameter value"}`},                                              // insistence/RuoYi-Vue3-FastAPI
		{"", "SchemaRegistryApi.credentials.ts", `{ name: 'OAuth2 Client Credentials', value: 'oAuth2ClientCredentials' },`}, // n8n-io/n8n
		{"", "credential.generated.ts", `{ name: 'Create a Credential', value: 'createCredential' },`},
		{"", "a.vue", `const o = [{ label: 'Forgot password', value: 'forgot' }, { label: 'Password and key', value: 'both' }];`},
		{"", "PromotionProviderDialog.vue", `<script>const o = [{ label: t('settings.promotions.authType.sshKey'), value: 'ssh-key' }];</script>`},
		{"", "a.ts", `{ name: 'sessionId', type: 'string', default: '={{ $json["sessionId"] }}' }`}, {"", "a.ts", `{ name: 'key', default: 'email' }`},
		{"", "a.json", `{"id": "0", "name": "pass", "value": "={{ $runIndex }}"}`},
		{"", "protection.spec.ts", `{ key: 'PRIVATE-KEY', value: 'safe value' }`}, {"", "a.spec.js", `{ key: 'long_key', value: LONG_VALUE }`}, // danny-avila/LibreChat
		// No string.
		{"", "a.yaml", "- name: password\n  value: true"}, {"", "a.js", `{ name: 'password', value: true }`}, {"", "a.json", `{"name": "password", "value": null}`},
		{"", "a.yaml", "password:\n  default: false"}, {"", "a.js", `<Field name="password" value={password} />`},
		{"", "InsertTest.php", `['key' => 'password', 'value' => $hash]`}, // codeigniter4/CodeIgniter4
		{"", "Login.vue", `<input name="password" :value="form.password">`}, {"", "a.py", `Param(name="token", default=None)`},
		{"", "config.vue", `<el-form-item label="SMTP 密码" prop="pass" :required="!passConfigured">`}, // elunez/eladmin
		// A template, a reference, where the secret is.
		{"", "deploy.yaml", "- name: DB_PASSWORD\n  value: ${DB_PASSWORD}"}, {"", "deploy.yaml", "- name: DB_PASSWORD\n  value: \"$(DB_PASS)\""},
		{"", "deploy.yaml", "- name: DB_PASSWORD\n  value: {{ .Values.db.password | quote }}"}, {"", "deploy.yaml", "- {name: DB_PASSWORD, value: \"{{ db_password }}\"}"},
		{"", "deploy.yaml", "- name: JWT_SECRET\n  valueFrom:\n    secretKeyRef:\n      name: librechat\n      key: jwt"}, // danny-avila/LibreChat
		{"", "main.tf", `{ name = "DB_PASSWORD", value = var.db_password }`}, {"", "main.tf", `{ name = "DB_PASSWORD", value = "${var.db_password}" }`},
		{"", "outputs.tf", "output \"hangfire_password\" {\n  value = random_password.hangfire.result\n}"}, // fullstackhero/dotnet-starter-kit
		{"", "a.tf", `{ name = "public_key", value = file("wu-tang-pubkey") }`},                            // hashicorp/terraform-provider-aws
		{"", "fnox.toml", `GHCR_PASSWORD = { provider = "op", value = "ghcr/credential" }`},
		{"", "fnox.toml", `FLY_API_TOKEN = { provider = "op", value = "fly/credential" }`}, // thechangelog/changelog.com
		{"", "integrations.html", `<input type="text" name="linkace_api_key" value="{{ .form.LinkAceAPIKey }}">`}, {"", "a.js", `{ name: 'token', value: process.env.TOKEN }`},
		// Nothing yet, and a form's elements.
		{"", "login.html", `<input type="password" name="password" value="" placeholder="Your password">`},
		{"", "login.html", `<button type="submit" name="reset_password" value="reset">Reset</button>`},
		{"", "a.html", `<input type="radio" name="pwgen_type" id="pwgen_type_passphrase" value="passphrase2">`}, // pglombardo/PasswordPusher
		// A parameter's description, and what a file of texts says.
		{"", "openapi.yaml", "- name: zotero_api_key\n  in: query\n  description: Zotero API Key\n  required: true"}, // danny-avila/LibreChat
		{"", "RestAPI.ts", `{ "name": "apikey", "in": "query", "schema": { "type": "string" } }`},                    // ether/etherpad-lite
		{"", "A.cs", `/// <param name="cancellationToken">A token to cancel with.</param>`},
		{"", "Login.resx", `<data name="Password" xml:space="preserve"><value>Passwort</value></data>`}, {"", "strings.xml", `<string name="password">Contraseña</string>`},
		{"", "Info.plist", "<key>NSPasswordUsageDescription</key>\n<string>To sign in</string>"}, {"", "package-lock.json", `{"packages": {"x": {"dependencies": {"cookie": "^0.7.1"}}}}`},
		// A scope: its address is a name's end.
		{"", "a.json", `[{"name": "https://example.com/v1/oauth_token", "value": "Read and write"}]`},
	})
	projected(t, "a.txt", `value": "x"`) // no text before it
	// The end of a text is no member. "Public Key" is hidden for its own name.
	if got := projected(t, "settings.json", `{"Public Key": "Public Key", "No value": "No value"}`); !strings.Contains(got, `"No value": "No value"`) { // authelia/authelia
		t.Errorf("got %q", got)
	}
}
