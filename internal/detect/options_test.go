package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// A secret that a command's option takes, in a shell, in a list of its words,
// and in what says how to run it. Most stand so in the documentation of
// authelia/authelia, healthchecks/healthchecks and the workflows of others.
func TestSecretOfAnOption(t *testing.T) {
	random, words := testkit.Entropy(24, 1911), "Zeytin"+"-Kapi-"+"4817"
	expectHidden(t, []inFile{
		{"", "run.sh", "deploy --password PW --region eu"}, {"", "run.sh", "deploy --region eu --password PW"}, {"", "run.sh", "deploy --db-password 'PW' && echo done"},
		{"", "run.sh", "deploy \\\n  --password \"PW\" \\\n  --region eu"}, {"", "run.sh", "deploy --password \\\n    PW"}, {"", "run.sh", "sh -c \"deploy --password PW\""},
		{"", "run.sh", "sh -c \"deploy --password 'PW'\""}, {"", "a.go", `"deploy --password \"PW\" --region eu"`}, {"", "a.md", `{"command": "deploy --password \"PW\" --region eu", …}`},
		{"", "totp.md", "authelia storage user totp delete john --postgres.password PW --config a.yml"}, // authelia/authelia
		{"", "README.md", "Run `deploy --password PW` once."}, {"", "Makefile", "db:\n\tdeploy --password PW"},
		{"", "ci.yml", "    - run: deploy --password PW"}, {"", "package.json", `{"scripts": {"seed": "node seed.js --password PW"}}`},
		{"", "run.ps1", "Connect-Db -User sa -Password 'PW'"}, {"", "run.sh", "keytool -list -keystore a.jks -storepass PW"},
		{"", "run.sh", "gpg --batch --passphrase PW -d a.gpg"}, {"", "run.sh", "openssl pkcs12 -export -in a.crt -password pass:PW -out a.pfx"},
		// A pair of options.
		{"", "run.sh", "aws ssm put-parameter --name /prod/db_password --type SecureString --value 'PW'"}, {"", "run.sh", "az keyvault secret set --value PW \\\n  --vault-name v \\\n  --name db-password"},
		{"", "run.sh", `gh secret set DB_PASSWORD --body "PW" -R o/r`},
		{"", "run.sh", "aws ssm put-parameter \\\n  --name /prod/db_password \\\n  --description \"" + strings.Repeat("Of the shop & its jobs; ", 40) + "\" \\\n  --value PW"}, {"", "run.sh", "az keyvault secret set --value PW --tags " + strings.Repeat("team=shop ", 40) + "--name db-password"},
		// A list of its words.
		{"", "Dockerfile", `CMD ["serve", "--password", "PW"]`}, {"", "compose.yml", `    command: ["redis-server", "--requirepass", "PW"]`},
		{"", "compose.yml", `    command: redis-server --requirepass PW`}, {"", "compose.yml", `command: [ "-user", "app", "-pass", "PW" ]`}, // bxcodec/go-clean-arch
		{"", "deploy.yaml", "args:\n  - --admin-password\n  - PW\n  - --verbose"}, {"", "deploy.yaml", "args:\n  - \"--admin-password\"\n  - \"PW\""},
		{"", "task.json", `{"command": ["serve", "--password", "PW"]}`}, {"", "a.go", `exec.Command("serve", "--password", "PW")`},
		{"", "a.py", `subprocess.run(["serve", "--password", "PW"])`}, {"", "a.rs", `r#"{"cmd":"docker login --password PW\ndocker push x"}"#`}, // atuinsh/atuin
	}, random, words)
	// A key of words is a name, and a password of letters is one only where the
	// command ends or its next option stands.
	expectHidden(t, []inFile{
		{"", "run.sh", "gh -token PW"}, {"", "run.sh", "huggingface-cli login --token PW"}, {"", "run.sh", "tool --api-key PW --model x"},
		{"", "run.sh", "az login --client-secret PW"}, {"", "run.sh", "aws secretsmanager create-secret --name db --secret-string PW"},
		{"", "helpers_test.go", `[]string{"--secret", "PW"}`}, // authelia/authelia
	}, random)
	expectHidden(t, []inFile{
		{"", "run.sh", "deploy --password PW --region eu"}, {"", "run.sh", "deploy --password PW"}, {"", "run.sh", "deploy --password PW | tee a.log"},
		{"", "a.md", "`deploy --password PW`"}, {"", "a.md", "Don't use `deploy --password 'PW' --region eu`"}, {"", "ci.yml", `test: ["CMD-SHELL", "kcadm.sh get realms --user admin --password PW || exit 1"]`}, // sqlpage/SQLPage
	}, "authelia"+"pw")

	expectReadable(t, []inFile{
		{"", "run.sh", "docker login -u app --password-stdin registry.example.com"}, {"", "run.sh", `deploy --password "$DB_PASSWORD" --region eu`},
		{"", "run.sh", "deploy --password $DB_PASSWORD"}, {"", "run.sh", "deploy --password ${{ secrets.DB_PASSWORD }}"}, {"", "run.sh", "deploy --password $(cat pw)"},
		{"", "run.sh", "openssl pkcs12 -export -password env:PFX_4817"}, {"", "run.sh", "openssl pkcs12 -export -password file:pw-4817"},
		{"", "run.sh", "aws ssm put-parameter --name /prod/db_password --value \"$X\""}, {"", "run.sh", "aws ssm put-parameter --name /prod/host --value db-host-4817"}, {"", "run.sh", "echo --name db_password; deploy --value db-host-4817"},
		{"", "run.sh", "echo --name db_password; echo --value db-host-4817\nput --name db_password\nput --value db-host-4817"},
		{"", "options.md", "### `--api-key PROVIDER=KEY`"}, // Aider-AI/aider
		{"", "run.sh", "deploy --token-file token-4817.txt"}, {"", "run.sh", "deploy --password --user app-4817"}, {"", "run.sh", "deploy --password - --region eu4817"}, {"", "run.sh", "deploy --password -j4 -it x4817"}, {"", "run.sh", "deploy --password\nsleep 4817"},
		{"", "run.sh", "psql --no-password app_4817"}, {"", "run.sh", "ansible-playbook --ask-become-pass site-4817.yml"}, // options that take none
		{"", "ci.yml", "        adduser --disabled-password user-4817"},                     // pgbouncer/pgbouncer
		{"", "share.ts", "deps.getUserById(id, '-password -__v -totpSecret -backupCodes')"}, // danny-avila/LibreChat: what a query leaves out
		{"", "deploy.yaml", "args:\n  - --admin-password\n  - --host=db-4817"}, {"", "deploy.yaml", "args:\n  - --admin-password\nhost: db-4817"},
		// In code the quote behind the option ends its string.
		{"", "a.md", `cmd = "deploy --password " + pw + " --region eu4817"`}, {"", "a.lua", `os.execute("deploy --password " .. pw .. " --region eu4817")`},
		{"", "a.md", `cmd = '--password "' + pw + '" --region eu4817'`}, {"", "a.md", `cmd = "deploy --password \"" + pw + "\" --region eu4817"`},
		// A template, a mask, a place to fill in.
		{"", "a.tpl", "deploy --password {{ .Values.password | quote }} --region eu"}, {"", "a.erb", "deploy --password <%= password %> --region eu"},
		{"", "a.md", "deploy --password your-password-here --region eu"}, {"", "a.md", "deploy --password YOUR_PASSWORD --region eu"},
		{"", "run.cmd", "deploy --password %PASSWORD% --region eu"}, {"", "a.md", "deploy --password ****** --region eu"},
		// What a command says of its options.
		{"", "a.md", "Pass the --password flag, or see the --password option."}, {"", "a.md", "      --postgres.password string              the PostgreSQL password"},
		{"", "a.md", "  --password TEXT  The password"}, {"", "a.md", "--password and --user2 go together"}, {"", "a.md", "aider --api-key openai=<key> --model x"}, // Aider-AI/aider
		{"", "a.go", `errors.New("cannot set both -random-password and -password flags")`}, // go-gitea/gitea
		{"", "a.py", `parser.add_argument("--password", "-p", help="the password of 2024")`}, {"", "a.py", `@click.option("--db-password", "db_password")`},
		{"", "a.js", `program.option('--password <password>', 'the password of the user');`}, {"", "a.go", `exec.Command("serve", "--password", password)`},
		// The same with "=", in the text of a test that has code in it.
		{testkit.FalsePositive, "redact_test.go", "\t\t`line = \"PASSWORD=\" + pw4817 + \"\\n\"`,"}, // charmbracelet/crush
	})
}

// A statement or a program's short flag that means a password.
func TestSecretOfAStatement(t *testing.T) {
	random, words := testkit.Entropy(24, 1912), "Zeytin"+"-Kapi-"+"4817"
	expectHidden(t, []inFile{
		{"", "a.sql", "CREATE USER app WITH PASSWORD 'PW';"}, {"", "a.sql", "alter role app superuser password 'PW'"}, {"", "ci.yml", `- run: psql -c "ALTER USER postgres WITH PASSWORD 'PW'"`},
		{"", "a.sql", "SET PASSWORD FOR 'app'@'%' = 'PW';"}, {"", "a.js", `await conn.query("SET PASSWORD = PASSWORD('PW')");`}, // mariadb-corporation/mariadb-connector-nodejs
		{"", "user_fabricator.rb", "  password     'PW'"}, // mastodon/mastodon
		{"", "Dockerfile", "ENV DB_PASSWORD PW"}, {"", ".cshrc", "setenv DB_PASSWORD PW"}, {"", "config.fish", "set -gx DB_PASSWORD PW"}, {"", "run.cmd", "setx DB_PASSWORD PW"},
		{"", "a.tcl", "r config set tls-key-file-pass PW"}, {"", "run.sh", "aws configure set aws_secret_access_key PW"},
		{"", "a.md", "Run `aws configure set aws_secret_access_key PW --profile prod`"}, {"", "a.md", "$ setenv DB_PASSWORD PW; make"}, // valkey-io/valkey
		{"", "run.sh", "docker login -u app -p PW registry.example.com"}, {"", "run.sh", "docker login \\\n  -u app \\\n  -p PW \\\n  registry.example.com"},
		{"", "run.sh", "helm registry login -u app -p 'PW' ghcr.io"}, {"", "run.sh", "oc login -u app -p PW"},
		{"", "run.sh", "mongodump --host db -u app -p PW --out x"}, {"", "compose.yml", "test: ['CMD-SHELL', 'redis-cli -p 26379 -a PW ping || exit 1']"}, // authelia/authelia
		{"", "ci.yml", `--health-cmd "/opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P PW -Q 'SELECT 1'"`}, {"", "run.sh", "sqlcmd -S db -U sa -P 'PW' -N"}, // codeigniter4/CodeIgniter4
		{"", "README.md", `docker exec -i ldap ldapadd -x -D "cn=admin,dc=example" -w PW < a.ldif`},                                              // n8n-io/n8n
		{"", "compose.yml", `test: mysql -h 127.0.0.1 -u root -p"PW" -e "select 1"`}, {"", "run.sh", `sh -c "mysqladmin -u root -p\"PW\" ping"`}, // sqlpage/SQLPage
		// A command that is a list of its words.
		{"", "compose.yml", `test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "-u", "app", "-pPW"]`}, {"", "compose.yml", `test: ["CMD","redis-cli","-a","PW","ping"]`}, // flipped-aurora/gin-vue-admin
		{"", "a.go", `exec.Command("mysqladmin", "-u", "root", "-pPW", "shutdown").Run()`}, {"", "a_test.go", `	"redis-cli", "-p", "26379", "-a", "PW", "--no-auth-warning",`}, // sqlc-dev/sqlc, authelia/authelia
		{"", "a.py", `subprocess.run(["docker", "login", "-u", "app", "-p", "PW", "registry.example.com"])`}, {"", "a.js", `spawn('sshpass', ['-p', 'PW', 'ssh', 'x'])`},
		{"", "a.py", `run(["aws", "ssm", "put-parameter", "--name", "/prod/db_password", "--value", "PW"])`}, {"", "run.sh", `mysql -u root "-pPW" app`},
		// A password that starts with "-".
		{"", "run.sh", "sshpass -p -PW ssh x"}, {"", "run.sh", "docker login -u app -p -PW ghcr.io"}, {"", "run.sh", "mysql -u root -p-PW app"}, {"", "Dockerfile", "ENV DB_PASSWORD -PW"},
		{testkit.Leak, "deploy.yaml", "command:\n  - redis-cli\n  - -a\n  - PW\n  - ping"},                    // one word a line: the 226 projects have one, with a variable
		{testkit.Leak, "task.json", `{"healthCheck": {"command": ["CMD", "redis-cli", "-a", "PW", "ping"]}}`}, // a document of JSON is read string by string
		// The value on the line below its name.
		{"", "secrets.md", "    password: |\n      PW"}, {"", "a.yaml", "password: >-\n  PW\nuser: app"}, // authelia/authelia
		{"", "a.ts", "const dbPassword =\n\t'PW';"}, {"", "a.py", "config = {\n    \"password\":\n        \"PW\",\n}"},
		{"", "a.json", `{"SecretId": "db", "SecretString": "PW"}`}, {"", "wp-config.php", `define( 'DB_PASSWORD', 'PW' );`},
		{"", "A.java", `Map.of("user", "app", "password", "PW")`}, {"", "A.java", `env.put("DB_PASSWORD", "PW");`}, // Stirling-Tools/Stirling-PDF
	}, random, words)

	expectReadable(t, []inFile{
		{"", "a.py", `f"CREATE USER app WITH PASSWORD '{password}'"`}, {"", "a.sh", `psql -c "ALTER USER app WITH PASSWORD '${DB_PASSWORD}'"`}, {"", "a.go", `"ALTER ROLE %s PASSWORD '%s'"`},
		{"", "a.sql", "set password_encryption = 'scram-sha-256';"}, {"", "config.md", "ALTER USER app PASSWORD 'SCRAM-SHA-256$<iterations>:<salt>$<storedkey>:<serverkey>'"}, // pgbouncer/pgbouncer
		{"", "configuration_example.py", "    'PASSWORD': '',           # PostgreSQL password\n    'HOST': 'db-host-4817',"}, // netbox-community/netbox
		{"", "Dockerfile", "ENV DB_PASSWORD $PASS"}, {"", "Dockerfile", "ENV DB_PASSWORD_FILE /run/secrets/db4817"}, {"", "a.sh", "set -x token4817 x"},
		{"", "a.md", "ENV DB_PASSWORD is required"}, {"", "a.md", "ENV DB_PASSWORD has 24 characters"},
		{"", "cli.md", "ruoyi config set sys.user.initPassword --env=dev"}, // insistence/RuoYi-Vue3-FastAPI
		{"", "a.md", "docker run -d --name mongo -p 27017:27017 mongo:7"}, {"", "a.md", "mongo -u app -p --authenticationDatabase admin"},
		{"", "run.sh", "docker run --name login -p 8080:8080 app"}, {"", "run.sh", "docker login -u app -p $CI_JOB_TOKEN"}, {"", "run.sh", "mysql -u root -p app_4817"},
		{"", "run.sh", `redis-cli -a "$REDIS_PASSWORD" ping`}, {"", "entrypoint.sh", `if sqlcmd -S localhost -U sa -P "$SA_PASSWORD" -Q "SELECT 1"; then`}, // sqlpage/SQLPage
		{"", "3-install.md", `      test: ['CMD-SHELL', 'mysqladmin ping -h 127.0.0.1 -u monica -p"$$MYSQL_PASSWORD"']`}, // monicahq/monica
		{"", "README.md", `docker compose exec mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD"'`},                     // huginn/huginn
		// In code the quote behind the flag ends its string, and what follows is no value.
		{"", "a.md", `cmd = "mysql -u root -p" + pw + " app4817"`}, {"", "a.php", `exec('mysqldump -u root -p' . $pw . ' app4817');`}, {"", "a.php", `exec('mysqldump -u root -p"' . $pw . '" app4817');`},
		{"", "run.sh", `mysql -u root '-p'"$PW4817" app`}, {"", "a.go", `exec.Command("mysqladmin", "-u", "root", "-p"+pw4817, "ping")`}, {"", "a.go", `exec.Command("docker", "login", "-p", pw4817, "ghcr.io")`},
		{"", "compose.yml", `test: ["CMD", "mysqladmin", "ping", "-u${MYSQL_USER}", "-p${MYSQL_PASSWORD}"]`}, {"", "compose.yml", `test: ["CMD", "redis-cli", "-p", "6380", "ping"]`}, // fastify/demo
		{"", "a.yaml", "token: |\n  one line of 2024\n  and another"}, {"", "a.yaml", "password: |\nuser: app-4817"},
		{"", "oauth2_service.py", "async def swagger_login(db: AsyncSession) -> AccessToken:\n    \"\"\"OAuth2 login of 2024\"\"\"\n    x = 1"}, // fastapi-best-architecture
		{"", "A.java", `Map.of("password", password, "user", "app-4817")`}, {"", "A.java", `Map.of("password", "********", "host", "db-4817")`}, // Stirling-Tools/Stirling-PDF
	})

	expectHidden(t, []inFile{
		// Known gaps: a program's own order of its words. In 226 projects there
		// are four such places, with a word everybody knows (authelia/authelia,
		// typeorm/typeorm, Stirling-Tools/Stirling-PDF), and 93 lines "password
		// X" with none. Of the rest there is no place at all.
		{testkit.Leak, "run.sh", "vault login PW"}, {testkit.Leak, "run.sh", "htpasswd -nb admin PW"}, {testkit.Leak, "run.sh", "echo 'app:PW' | chpasswd"},
		{testkit.Leak, "run.sh", "rabbitmqctl add_user app PW"}, {testkit.Leak, "run.sh", "mysqladmin -u root password PW"}, {testkit.Leak, "run.sh", "sqlplus app/PW@db"},
		{testkit.Leak, "run.sh", "smbclient //h/s -U 'app%PW'"}, {testkit.Leak, "run.sh", "skopeo copy --src-creds app:PW a b"}, {testkit.Leak, "run.sh", "zip -P PW a.zip b"},
		{testkit.Leak, "run.sh", "mc alias set s3 https://s3.example.com app PW"}, {testkit.Leak, "run.ps1", "ConvertTo-SecureString 'PW' -AsPlainText -Force"},
		{testkit.Leak, "run.sh", "echo '##vso[task.setvariable variable=DB_PASSWORD]PW'"}, {testkit.Leak, ".msmtprc", "account x\npassword PW"},
		{testkit.Leak, "haproxy.cfg", "user app password PW"}, {testkit.Leak, "router.cfg", "enable secret PW"}, {testkit.Leak, "run.sh", "cargo login PW"},
		{testkit.Leak, "run.sh", "7z a -pPW a.7z a"}, {testkit.Leak, "run.sh", "http -a app:PW https://example.com"},
	}, random, words)
}

// What people put a password in: settings of programs, commands, pipelines.
// Before the forms above were read, 70 of 211 such places were hidden.
func TestSecretInSettingsAndCommands(t *testing.T) {
	random, words := testkit.Entropy(24, 1913), "Zeytin"+"-Kapi-"+"4817"
	expectHidden(t, []inFile{
		{"", "prod.tfvars", `db_password = "PW"`},
		{"", "a.json", `{"args": ["--password=PW"]}`},
		{"", "a.json", `{"Env": ["DB_PASSWORD=PW"]}`},
		{"", "a.xml", `<property name="password" value="PW"/>`},
		{"", "phpunit.xml", `<php><env name="DB_PASSWORD" value="PW"/></php>`},
		{"", "tomcat-users.xml", `<user username="admin" password="PW" roles="manager-gui"/>`},
		{"", "NuGet.config", `<packageSourceCredentials><x><add key="Username" value="bob" /><add key="ClearTextPassword" value="PW" /></x></packageSourceCredentials>`},
		{"", "a.cs", `new Dictionary<string, string> { ["DB_PASSWORD"] = "PW" }`},
		{"", "Jenkinsfile", "environment { DB_PASSWORD = 'PW' }"},
		{"", "Jenkinsfile", `withEnv(["DB_PASSWORD=PW"]) { sh 'x' }`},
		{"", "A.java", `env.put("DB_PASSWORD", "PW");`},
		{"", "Dockerfile", "FROM x\nENV DB_PASSWORD=PW"},
		{"", "Dockerfile", "FROM x\nENV A=1 DB_PASSWORD=PW"},
		{"", "Dockerfile", "FROM x\nARG DB_PASSWORD=PW"},
		{"", "Dockerfile", "FROM x\nLABEL api_key=\"PW\""},
		{"", "compose.yml", "services:\n  a:\n    command: --requirepass PW"},
		{"", "a.yaml", "args:\n  - --password=PW"},
		{"", "kustomization.yaml", "secretGenerator:\n  - name: db\n    literals:\n      - password=PW"},
		{"", "tasks.yml", "- set_fact:\n    db_password: PW"},
		{"", "tasks.yml", "- mysql_user: name=app password=PW priv=*.*:ALL"},
		{"", "hosts", "db1 ansible_host=10.0.0.5 ansible_user=root ansible_ssh_pass=PW"},
		{"", "inventory.ini", "[db]\ndb1 ansible_become_pass=PW"},
		{"", ".github/workflows/a.yml", "    steps:\n      - uses: docker/login-action@v3\n        with:\n          username: bob\n          password: PW"},
		{"", ".github/workflows/a.yml", "    env:\n      DB_PASSWORD: PW"},
		{"", "azure-pipelines.yml", "variables:\n  - name: dbPassword\n    value: PW"},
		{"", ".npmrc", "//registry.npmjs.org/:_authToken=PW"},
		{"", ".npmrc", "//registry.example.com/:_password=PW"},
		{"", ".pypirc", "[pypi]\nusername = __token__\npassword = PW"},
		{"", "gradle.properties", "signing.password=PW\nmavenPassword=PW"},
		{"", ".my.cnf", "[client]\nuser=root\npassword=PW"},
		{"", ".s3cfg", "secret_key = PW"},
		{"", "rclone.conf", "[x]\ntype = sftp\npass = PW"},
		{"", "redis.conf", "requirepass PW"},
		{"", "a.properties", "spring.datasource.password=PW"},
		{"", "a.toml", `password = "PW"`},
		{"", "a.sql", "CREATE USER 'app'@'%' IDENTIFIED BY 'PW';"},
		{"", "run.sh", "deploy --password=PW --region eu"},
		{"", "run.sh", `deploy --password="PW" --region eu`},
		{"", "run.sh", "deploy --token=PW"},
		{"", "run.sh", "flyway -password=PW migrate"},
		{"", "run.sh", `aws lambda update-function-configuration --function-name x --environment "Variables={DB_PASSWORD=PW}"`},
		{"", "run.sh", "az webapp config appsettings set --name x --settings DB_PASSWORD=PW"},
		{"", "run.sh", "gcloud sql users set-password root --instance x --password=PW"},
		{"", "run.sh", "gcloud run deploy x --set-env-vars DB_PASSWORD=PW"},
		{"", "run.sh", "gcloud run deploy x --set-env-vars A=1,DB_PASSWORD=PW,B=2"},
		{"", "run.sh", "kubectl create secret generic db --from-literal=password=PW"},
		{"", "run.sh", "kubectl create secret docker-registry x --docker-username=bob --docker-password=PW"},
		{"", "run.sh", "kubectl config set-credentials x --token=PW"},
		{"", "run.sh", "helm install x y --set auth.password=PW"},
		{"", "run.sh", "helm install x y --set a=1,auth.password=PW,b=2"},
		{"", "run.sh", "docker run -e DB_PASSWORD=PW x"},
		{"", "run.sh", "docker run --env DB_PASSWORD=PW x"},
		{"", "run.sh", "docker build --build-arg NPM_TOKEN=PW ."},
		{"", "run.sh", "heroku config:set DB_PASSWORD=PW"},
		{"", "run.sh", "fly secrets set DB_PASSWORD=PW"},
		{"", "run.sh", "vault kv put secret/db password=PW"},
		{"", "run.sh", "mysql -u root -pPW app"},
		{"", "run.sh", "mysql -u root --password=PW app"},
		{"", "run.sh", "PGPASSWORD=PW psql -h x"},
		{"", "run.sh", "psql postgres://bob:PW@x/db"},
		{"", "run.sh", `psql "host=x password=PW user=bob"`},
		{"", "run.sh", "sshpass -p PW ssh x"},
		{"", "run.sh", "sshpass -p 'PW' ssh x"},
		{"", "run.sh", "openssl rsa -in a.key -passin pass:PW -out b.key"},
		{"", "run.sh", "wget --user=bob --password=PW https://x"},
		{"", "run.sh", "java -Djavax.net.ssl.trustStorePassword=PW -jar a.jar"},
		{"", "run.sh", "gradle publish -PmavenPassword=PW"},
		{"", "run.sh", "sonar-scanner -Dsonar.token=PW"},
		{"", "run.ps1", `$env:DB_PASSWORD = "PW"`},
		{"", "run.bat", "set DB_PASSWORD=PW"},
		// Open before.
		{"", "main.tf", "  set_sensitive {\n    name  = \"auth.password\"\n    value = \"PW\"\n  }"},
		{"", "main.tf", "resource \"azurerm_key_vault_secret\" \"db\" {\n  name         = \"db-password\"\n  value        = \"PW\"\n  key_vault_id = azurerm_key_vault.main.id\n}"},
		{"", ".ebextensions/a.config", "option_settings:\n  - namespace: aws:elasticbeanstalk:application:environment\n    option_name: DB_PASSWORD\n    value: PW"},
		{"", "params.json", `[{"ParameterKey": "DBPassword", "ParameterValue": "PW"}]`},
		{"", "a.json", `[{"Namespace": "aws:elasticbeanstalk:application:environment", "OptionName": "DB_PASSWORD", "Value": "PW"}]`},
		{"", "variables.tf.json", `{"variable": {"db_password": {"default": "PW"}}}`},
		{"", "h.json", `{"headers": {"Set-Cookie": "session=PW; Path=/"}}`},
		{"", "a.json", `{"command": "deploy --password PW --region eu"}`},
		{"", "a.xml", `<parameter name="password">PW</parameter>`},
		{"", "a.ts", "const env = [\n  {\n    name: \"DB_PASSWORD\",\n    value: \"PW\",\n  },\n];"},
		{"", "a.go", "var env = []corev1.EnvVar{\n\t{\n\t\tName:  \"DB_PASSWORD\",\n\t\tValue: \"PW\",\n\t},\n}"},
		{"", "a.cs", `new KeyValuePair<string, string>("DB_PASSWORD", "PW")`},
		{"", "Dockerfile", "FROM x\nENV DB_PASSWORD \"PW\""},
		{"", "run.sh", "tool --dbPassword PW"},
		{"", "run.sh", "tool --db_password PW"},
		{"", "Dockerfile", "FROM x\nRUN tool --password PW"},
		{"", "run.sh", "az sql server create --name x --admin-user bob --admin-password PW"},
		{"", "run.sh", "aws rds create-db-instance --master-username bob --master-user-password PW"},
		{"", "run.sh", "podman login -u bob -p PW registry.example.com"},
		{"", "run.sh", "gh secret set DB_PASSWORD -b PW"},
		{"", "run.sh", "keytool -genkey -storepass PW -keypass PW"},
		{"", "run.sh", "twine upload -u bob -p PW dist/*"},
		{"", "run.sh", "npm config set //registry.npmjs.org/:_authToken PW"},
		{"", "run.bat", `setx DB_PASSWORD "PW"`},
	}, random, words)
	expectHidden(t, []inFile{
		{"", "res/values/strings.xml", `<resources><string name="api_key">PW</string></resources>`},
		{"", "a.js", `vars.push({ key: "api_key", value: "PW" });`},
		{"", "wp-config.php", "<?php\ndefine('AUTH_KEY', 'PW');"},
		{"", "run.sh", "sentry-cli --auth-token PW releases list"},
		{"", "run.sh", "dotnet nuget push a.nupkg --api-key PW --source x"},
	}, random)
}
