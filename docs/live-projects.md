# Live projects: do real projects open in the sandbox without getting stuck

2026-12-18, branch `live-projects`. 8 open-source applications chosen from GitHub, with their own databases and fake secrets, were opened first without the proxy, then with the redaction proxy. The aim: find where we get stuck, fix what gets stuck, show it with numbers.

## How it was measured

- **The projects** were shallow-cloned and none of them was run on the Mac: every command ran inside a container. The services came from Docker Official images (postgres, mysql, redis, mongo).
- **The secrets** are generated in each run: DB passwords, JWT/application keys, keys in the form of Stripe, AWS, GitHub and SendGrid. They are put into `.env`, `conf/app.ini` and `config/database.yml` files, as the user would write them.
- **Run without the proxy:** the sandbox's base image (`redactproxy-opencode-base:2.2.7`) and the same tool lines, the same user (uid 501), on the same network as the services, no proxy. To tell the project's own trouble apart.
- **Run with the proxy:** `discover`, then the code of `redactproxy launch` (`tools/live/launch`), database hosts in the policy (`allow` + `uninspected`), `-sandbox-dockerfile` if needed. A script instead of an agent: setup, migration, starting the server, requests to the server (read and write).
- **Console:** when a step fails, the script does what the user would do and counts it: `approve` for a waiting approval, `allow` for a blocked host, `fp` if the marker in the error message is not a secret. It approves nothing that the console didn't ask.
- **Service names** are like `db.rplive.internal`, like a development server. When tried with the project's Compose name (`db`), launch doesn't open at all (open problem 1).
- **Leak check:** every generated secret is searched for in the sandbox's files (`/workspace`, `/home/sandbox`, `/tmp`), in the environment and command lines of processes, in the output of every step and in the proxy log.

## Result

In the column with the proxy, "before" is the first run, "after" is the last run after the fixes in this branch. Manual steps: everything the user did, the policy and `-sandbox-dockerfile` included. Time is the sum of the steps; launch also took 11-69 s (the sandbox image is built for each new project: the tool lines come after the CA layer, so they don't come from the cache).

| Project | Stack | Without proxy | With proxy, before | With proxy, after | Manual steps (after) | Steps s (without proxy / proxy) |
|---|---|---|---|---|---|---|
| django-on-docker | Django, Postgres | opened | stuck at migrate: `hello_django` from the sample file hidden everywhere | opened | 4: policy, `approve` 1, `fp` 2 | 14 / 36 |
| microblog | Flask, Postgres, Redis | opened | opened | opened | 1: policy | 29 / 34 |
| node-express-boilerplate | Express, MongoDB | opened | stuck at install: npm crawled for 13 min and failed | stuck at start: MongoDB login (not supported) | 3: policy, `fp` 1, `allow` 1 (SMTP, still blocked) | 106 / 100 |
| node-express-realworld | Express, Prisma, Postgres | opened | stuck at generate: Prisma engine, 502 | opened | 1: policy | 38 / 47 |
| go-gin-example | Go, MySQL, Redis | opened | stuck at build: `vendor/` case difference (open problem 7) | opened (`-mod=mod`) | 3: policy, `-sandbox-dockerfile`, `approve` 1 | 19 / 31 |
| spring-petclinic | Spring Boot, Postgres | opened | stuck at build: no CA in Java (PKIX) | opened | 4: policy, `-sandbox-dockerfile`, `fp` 1, `approve` 1 (the script did 5 more `allow`, mirrors that Maven tried, they weren't needed) | 132 / 181 |
| laravel-realworld | Laravel 8, MySQL | opened | stuck at install: `self.version`, `file` | opened (after the detect fixes; GitHub archive hosts under `registries` in the policy, open problem 9) | 4: policy (DB host), policy (`registries`), `-sandbox-dockerfile`, `approve` 1 | 34 / 45 |
| codetriage | Rails 8, Postgres, Redis | opened | stuck at install: bundler didn't install a single gem in 5 min, proxy at 100 % CPU | opened (after the detect fixes) | 2: policy, `-sandbox-dockerfile`; 0 steps at the console | 70 / 53 |

Summary: 8 of 8 projects open without the proxy. With the proxy, **1** opened in the first run (microblog), after the fixes **7** open. The only project that is stuck is stuck because of the unsupported MongoDB (boilerplate). laravel and codetriage opened after the detect fixes (`ace22b8`, `7c87556`); for laravel, the GitHub hosts that Composer downloads packages from had to be written into the policy by hand.

**The code of the last run:** laravel and codetriage ran again with `7c87556` and the working tree of that moment (only with the proxy; the times without the proxy are from the earlier run). The other six projects: `98de9c4` and this branch's working tree of that moment. The proxy image was built with the uncommitted changes of the agent working on detect. The launch commits that came later (preflight, `-home-credentials`, `redactproxy tui`) didn't measure this table; the harness doesn't go through preflight, it calls `launch.Launch` directly.

**Leak:** in no run did any of the generated secrets show up in clear in the sandbox's files, its processes, the step outputs or the proxy log (codetriage's new run included).

**Database on the host** (like `docker compose up db`, port on the Mac's loopback, `host.docker.internal` in `.env`): microblog opened with Postgres and Redis with 0 console steps (`DB_ON_HOST=1`). On that day, if `.env` said `localhost`, it didn't work in the sandbox; since 2026-12-24 `allow localhost:5432` is enough (`docs/database.md`).

## Fixes

| Commit | What got stuck | What changed |
|---|---|---|
| `483b662` | django-on-docker: `SQL_PASSWORD=hello_django` in `.env.dev-sample` was hidden; `hello_django` is also the name of the Django package, the directory name and `ROOT_URLCONF` became a marker, migrate failed | `discover` counts files ending in `-sample`, `-example`, `-template` as samples too (like `.env.example`) |
| `086a178` | spring-petclinic: the Java that came with `-sandbox-dockerfile` didn't have the proxy's CA, Maven failed with a PKIX error | `keytool` import after the user's lines |
| `739bff7` | node-express-boilerplate: `npm install` without a lockfile crawled for 13 min and failed; in 20 MB packuments the detectors hid thousands of maintainer e-mail addresses (in a single document 12,313 e-mail addresses, 125 "cards", 144 "passwords") | A public registry's text reply doesn't go through the detectors |
| `08c648a`, `98de9c4` | The same install still took minutes: a new Cloudflare cookie in every npm reply (`__cf_bm`) and another Fastly backend address in every rubygems reply (`X-Backend`) entered the store as a new value. Each new value rebuilds the known-value matcher and scans the projection from the start: in the profile 65 % (npm) and 90 % (bundler) of the CPU, TCP connection to the proxy 1-5 s | In a public registry's headers only known values are masked. npm install 75-105 s (without proxy 106-114 s) |
| `de7bd13` | laravel-realworld: the author e-mail addresses in `composer.lock` had become known values; the scan in the first fix, seeing them in the packagist reply, refused the whole reply | In registry text the known value is masked, the reply is not refused (up to 64 MB) |
| 2026-12-22 | healthchecks, gitea and djangoproject.com: a sample password or author address in the repo also occurred in the `.metadata` file or Go module of a package being installed; masking or cutting broke pip's and Go's hash check (in codetriage, bundler's: `/versions`, open problem 1) | Only the reply to a request without credentials of hosts that serve published files (`gateway.publishedFiles`) passes as it is; the npm and PyPI indexes and the registries the user adds are as before |
| `f785491` | node-express-realworld: Prisma downloads its engines from `binaries.prisma.sh`; the host was not in `allow`, after `allow` the binary reply was refused in strict mode (502) and the console said nothing about it | The host is in the built-in registry list and in the default policy. The project opens with 0 console steps |

On the harness side: `tools/live/launch` takes `-sandbox-dockerfile`, `up()` in `tools/live/live.py` passes it on. The `-yes` of `tools/live/launch` is now `-home-credentials` (launch doesn't ask anymore), the unused `Deps.Confirm` was deleted.

## False positives for detect

All of them are values from real projects. 1-6 and 8-10 are fixed (`ace22b8`, `9d4ed0b`, `7c87556`, `words`; tests in `internal/detect/liveprojects_test.go`); part of 7 too (the `::class` in `Kernel.php`, class names, Ruby symbols). The list below is the state before the fix.

After the fixes, the findings in the files of the 8 projects went down from 355 to 260 (`ipv4` 97 → 17, the rest are real addresses in fixtures). On the source code corpus (`tools/cl100k/measure.sh`, 18 repos, 2.1 M lines) 3392 → 3366; on the labelled secret set, found 9556/10800 and matched 8578 stayed the same.

The cost of the fixes, known: (a) in `.env`, under a key whose name doesn't say secret, a value made of words joined with dots or hyphens is no longer hidden (`NOTE=correct-horse-battery-staple`); (b) in `.env`, the value of a key whose name only looks like a session name but ends in a setting word (`SESSION_DRIVER`, `AUTH_HOST`...) is not hidden if it doesn't look random; (c) in the same file, a plain word under a weak name (`AUTH_ADMIN=strict`) and `IDENTIFIED BY 'word'` are hidden in place but not matched elsewhere (in paranoid mode they are matched); (d) in a line of the form `Using|Fetching|Installing <name> <a.b.c.d>` and after the word `Rails `, a number in four parts counts as a version: the address in a log line that ends with `Installing agent 10.0.0.1` is not hidden (except for `from`, `host`, `proxy`, `server`, `address`, `gateway`, `node`, `peer`).

The costs that the `code` commit brought, waiting for approval (`docs/open-decisions.md`, "Proposals"): (e) a number of up to five digits that stands without quotes in a source file (`pin = 4821`) is not hidden; (f) a value that was found only by a guess (key name, host form) and that also occurs as a name in the code when the session starts passes in clear outside the place where it was found (in paranoid mode it is matched); (g) a value that reads like a word in an `X-API-Key` or `Authorization` header (`Bearer my-own-secret`), a plain word after `requirepass` inside a sentence, and a password followed by a colon or standing in Markdown's code quotes (`invalid password: hunter2: refused`, `` Password: `hunter2` ``; if it doesn't look random) are hidden only in their place; (h) a password that is exactly `hashed` or `encrypted` is not hidden; (i) if the sandbox writes the marker of a value that is hidden only in its place to a spot where no rule would find it, or git moves that line there (merge, revert), from then on the value is hidden in that spot too, even a word like `test` or `time.Local`; also in the lines of that file that the sandbox didn't read in clear, not in the other files (`fp` at the console undoes it); the marker of a value of one to three characters stays a marker in that spot in the real file too.

The costs that the `words` commit brought, waiting for approval (the same heading): (j) outside a secret file, a password that stands only in a language file and is made of words (`demo_password: "two words"` in `config/locales/en.yml`) is hidden only in its place; so are the word in at least three `| Pass: word and more |` cells that stand side by side in a table, and the word in front of a host that can't exist (`@host`, `.example`); (k) an address in four parts written like a version, section or OID is not hidden, unless it was found as an address somewhere else (`bump gateway to 52.14.23.67`).

1. **A 4-part version is taken for IPv4** (rule `ipv4`): `gem "rails", "8.1.4.1"` in codetriage's `Gemfile` becomes `198.19.136.180` in the sandbox, 77 stand-ins in `Gemfile.lock`. Bundler can't find the gem; when the versions that are known values are masked in rubygems' `/versions` file, the checksum doesn't match and bundler falls back to the whole index (one request per gem: hours). When the version goes in a URL, it also asks for approval. Rails versions have 4 parts: **it stops all Rails projects.** The user can't remove the stand-in with `fp`: what the agent sees has no marker ID (since 2026-12-22 `fp 198.19.136.180` works).
2. **Short ordinary values in `.env` are taken for tokens** (rule `secret-heavy-env`): `SQL_ENGINE=django.db.backends.postgresql`, `SQL_HOST=db.rplive.internal` (not a host stand-in, a token), Laravel's `CACHE_DRIVER=file`. `file` then matches everywhere: in the packagist metadata the package name `phpunit/php-file-iterator` becomes a marker, composer can't resolve it, and its cache gets corrupted too. **With the default Laravel `.env` it stops every Laravel project.**
3. **A value is a token when `auth` appears in the key name** (rule `key-context`): in `composer.lock` `"illuminate/auth": "self.version"`, `"JWTAuth": "Tymon\\JWTAuth\\..."`.
4. **The password in sample SQL, everywhere** (rule `sql-identified-by`): `IDENTIFIED BY 'petclinic'` in spring-petclinic's `user.sql`. `petclinic` is also the artifactId, the DB name and the DB user: the user name goes as a marker, login fails, the jar's name is a marker. It passes with `fp`.
5. **`async` is taken for a password** (rule `assignment`): node-express-boilerplate `src/services/auth.service.js`.
6. **Rails migration file names** (`db/migrate/20120222223509_...rb`): `discover` prints the warning "the agent sees this name as it is" for 88 files.
7. **Code, lock files and READMEs:** 35 stand-ins of password and token type in Laravel's `app/Http/Kernel.php`, 5 in `app/Models/Article.php`; 22 passwords in `yarn.lock`; 13 in node-express-realworld's `auth.service.test.ts`; e-mail addresses and passwords in READMEs. It didn't break the application but it breaks the code the model sees. **Fixed for source files** (2026-12-22): in a source file the rule `assignment`, the header rules, `internal-hostname` and the gitleaks rules that find by service name look only at strings, comments and text between tags (`internal/detect/source.go`; tests in `source_test.go`). `password: String?`, `time.Local`, `Rails.env.local?`, `dropboxApiType: ICredentialType` (1118 places in n8n) stay as code.
8. **A word learned from a document or from test output** (rules `assignment`, `redis-password`, `api-key-header`, `authorization-header`): ``null` `` from the text `` `"password": null` `` in the CHANGELOG, `:param password: 密码`, `--- PASS: TestAccCloudWatch...`, `With the requirepass option`, `'x-api-key': 'override'`, `Authorization: Bearer provides the user`, `` Password: `user` `` and `` Pass: `aria-pressed` buttons `` in a README, `password: pbkdf2: option ...` in an error text and, in source code, the name in front of an expression (`"key:#{id}"`, `` `session=${token}` ``) became known values and turned into markers in other files. Fixed. Laravel's `'password' => 'hashed'` line is no longer a finding.
9. **A decimal number is taken for a card number** (rule `card`): `0.442430344268235`, `464269060800000.0`. Fixed.
10. **Text learned from one line in every file** (in the scan of 226 projects, 138,257 lines in 26 projects; 133,696 of them in 47 binary files that are withheld whole because such a value occurs in them). The first projection now also searches everywhere for a value learned later; that is why a junk value takes effect at the first opening. Causes: translations in language files (`'password' => 'mot de passe'`, `"API key": "API-kulcs"`), the credential type in a secret file (`"type": "googleDriveOAuth2Api"`), a verdict table (`Pass: data-model and contracts omitted`; in monica 109 files named `data-model.md`), the next HTML attribute (`for="password" :value="…"`), .NET's public `PublicKeyToken` (116,285 lines on its own, `nuget.exe`), a browser version (`Chrome/141.0.0.0`), `(redacted)` and the like. Fixed (tests in `spokenwords_test.go`, `number_test.go`, `constants_test.go`). Left open on purpose: the second name of a condition (`? 'judge-pass' : 'judge-fail'`), a sentence on its own (`password: auto-generate`), `a1b2c3d4e5f6`, `test-key`, a token that is a one-word name (`dundermifflin`). Nothing tells these apart from a real password, so they become markers everywhere they occur (`TestWordsThatStayKnown`).

## Open problems

None of them was fixed in this branch.

1. **The project's own Compose services.** `.env` mostly says `DB_HOST=db`. The policy refuses a single-label name (`"db": not a host pattern`), launch doesn't open. Even if it didn't refuse, the sandbox can't reach the `db` in the user's Compose network. Today's way: publish the service on the host and write `host.docker.internal`, or a server with a full name.
2. **Every new value in the store is expensive.** It is closed for registries, the general problem stays: a new value scans all files of the projection from the start (`fsproj.Sync` → `rescrub`). The known-value matcher is no longer rebuilt from the start, it grows with new values (`detect.knownSet.grow`). Any host that returns a new cookie or address in every reply pins the proxy to the CPU.
3. **No policy list except `allow` changes while running** (`registries`, `uninspected`): for a port without TLS, such as SMTP, or for files that can't be redacted, a policy file and a relaunch are needed. A binary reply turned back in strict mode now shows on the console too: one line per host, with the name of the list that would let the file in (`registries`). Before, the user typed `allow HOST`, the file still didn't come, and only the sandbox saw why. A file that an allowed host gives to everybody (a web font, Chrome's zip, Eclipse's jar) now comes without `registries` too.
4. **No MongoDB** (`docs/database.md`): boilerplate fails at login.
5. **After `fp` the projection rewrites the files within a few seconds.** A command retried right away sees the old marker (seen in spring).
6. **When a value in a directory name is `fp`ed, the projection splits the directory:** part of it stays in a directory with the marker's name (seen in django before `483b662`).
7. **The projection is case-sensitive, the workspace on the Mac is not:** go-gin-example's `vendor/github.com/Unknwon` directory is imported as `unknwon`; it compiles on the Mac, it doesn't compile in the sandbox. `-mod=mod` was used in the measurement.
8. **Build output that contains a known value** (in spring, `target/spring-<marker>.jar`) stays only in the sandbox.
9. **Composer downloads packages from GitHub as zip** (`api.github.com/repos/.../zipball`, `codeload.github.com`). **It stopped every Composer project at the first install:** neither was in the default policy, and `allow` wasn't enough either (the binary reply was refused with 502). By the user's decision (2026-12-23), downloads from GitHub that need no login were opened (`public_github`; `docs/open-decisions.md`, "Decided"). The Gradle wrapper was stuck at the same place too: `services.gradle.org` redirects to `github.com/gradle/gradle-distributions` for Gradle itself (seen on 2026-12-22 with 4.6, 7.6, 8.14.4 and 9.4.0). The proxy now follows that redirect, without `github.com` entering the policy (`docs/open-decisions.md`, `redirect`).

### The Ship of Theseus gap

The same characters are a secret in one place and ordinary text in another; looking only at them, you can't tell which it is. Every way of telling them apart gives something up. Both are known gaps, both are marked in `TestShipOfTheseus` (`internal/detect/theseus_test.go`).

- **A password that looks like a word, inside a longer word.** The password of vaultwarden's test database is `warden`; once the password is learned, the inside of the name `vaultwarden` is hidden too and the project doesn't compile. If the password weren't searched for inside long words, this would close, but then it would stay in clear inside `mywarden1`. For now it is searched for (the user, 2026-12-24: to be talked about later). A host's name does the same: n8n has a test with `app.local`, and its server's `this.app.locals` doesn't compile with a marker in it.
- **IP or version.** `8.1.4.1` can be both. If there is no word beside it that says it is an address, it is hidden only where it stands and not searched for elsewhere; otherwise downloading the package stopped. The cost: a real public IP written like a version can pass in clear in the places where only known values are searched for.

## Projects

| Project | Repo | Services | Done for the measurement |
|---|---|---|---|
| django-on-docker | testdrivenio/django-on-docker | Postgres | the value with spaces in `.env.dev` quoted |
| microblog | miguelgrinberg/microblog | Postgres, Redis | none |
| node-express-boilerplate | hagopj13/node-express-boilerplate | MongoDB | `NODE_ENV` added, `npm install --ignore-scripts` |
| node-express-realworld | gothinkster/node-express-realworld-example-app | Postgres (Prisma) | none |
| go-gin-example | eddycjy/go-gin-example | MySQL, Redis | `go build -mod=mod` (open problem 7), schema into MySQL with init |
| spring-petclinic | spring-projects/spring-petclinic | Postgres | Java from `maven:3-eclipse-temurin-21` |
| laravel-realworld | alexeymezenin/laravel-realworld-example-app | MySQL | the lock is for PHP 8.0: `composer update -W --no-security-blocking`; `registries` in the policy: `api.github.com`, `codeload.github.com` |
| codetriage | codetriage/CodeTriage | Postgres, Redis | Ruby from `ruby:4.0-bookworm` |

## Running it again

```
# clones: SRC/<project>/repo (projects.py gives the repo address)
git clone --depth 1 https://github.com/testdrivenio/django-on-docker SRC/django-on-docker/repo
python3 tools/live-projects/run.py SRC OUT                      # all, both modes
python3 tools/live-projects/run.py SRC OUT microblog --mode=proxy
DB_ON_HOST=1 python3 tools/live-projects/run.py SRC OUT microblog --mode=proxy
python3 tools/live-projects/summary.py OUT                      # table
```

Docker, Go and Python 3 are needed; the network is only for the clone, the Docker Official images and the package installs inside containers. The project is copied into a folder with the name of its repository, as a user's clone has it: the proxy takes the folder's name for the project's own and doesn't hide it. The containers are `rplive-p-*` and, the launcher's, `rp-<repository>-*`, deleted at the end of the run; the images (`rplive-proxy`, `rplive-p-*-plain`) stay. `KEEP=1` leaves the run up, `SKIP_PROXY_BUILD=1` doesn't rebuild the proxy image.

## In GitHub Actions, with nobody at the console

Each push to the branch `claude/bench` starts `.github/workflows/bench.yml`: one job for each project named in `tools/live-projects/bench.txt`, opened first without the proxy, then with the redaction proxy (`run.py`, `UNATTENDED=1`). No `approve`, `allow` or `fp` is given and no step is tried again, except one that the project itself fails now and then (`again` in its recipe): it gets a second try in every mode, without the proxy too, and the table says when it took it; what the console says is recorded word for word. Two things are done by hand before the start, and the table says so: the database's host is in the policy, the project's language and tools are in `-sandbox-dockerfile`. The hosts that a project wants beyond the default policy (`registries` in `repos.json`) are not given. A project that gets stuck this way is opened once more, this time with somebody who answers at the console (`--mode=answered`): the table says how many `approve`, `allow` and `fp` it took.

- **The result** is one table on the run's page, with the details in `bench.json` (artifact, 14 days). The same JSON is written into the job's log after both steps, between the lines `=== rplive result PROJECT-proxy begin ===` and `… end ===` (where artifacts can't be downloaded the log is read). Each step of a recipe has its own time: 15 minutes, 30 if its name begins with `build`; the job's two steps have 40 and 50 minutes. A green job means "there is a result", not "the project opened". A red job is the harness's trouble, and that project isn't counted; a project that doesn't open without the proxy either is counted apart.
- **Paranoid only:** with `[paranoid]` in the last commit's message the same projects are opened only without the proxy and with `--mode=paranoid` (like `bare`, with `"mode": "paranoid"` in the policy).
- **The start's one question:** with `[setup]` in the last commit's message the projects are opened three ways: without the proxy, with nothing prepared (`--mode=bare`), and with `--mode=setup`. The last is `bare` too, but somebody types `y` at the one question that the launcher asks before the sandbox starts, about everything that the project's files ask for (hosts, settings files that git ignores, databases). Nothing is typed before it, not even the line in the policy that opens a database in `bare`, and nobody answers anything after it. The table says what was asked, and what somebody would still have had to answer later; `bench.json` has both word for word (`asked_at_start`, `friction`), and what the answer opened and left closed (`opened_at_start`, `left_closed`). A recipe's settings files are in the folder before every start. In this mode that goes for those too which a step otherwise copies from a template first (`cp config.example.js config.js`): somebody who works on the project has them, and it is the launcher's job to find them.
- **For other projects** move the `#` at the beginning of the lines in `bench.txt` and push. The recipes are in `repos.json`: repo, pinned commit, services, generated secrets, steps and expected output. They were written by reading and run here for the first time: a step that fails without the proxy too may be the recipe's fault.
- **Price:** standard runners are free in a public repo. In a private one each job takes from the account's monthly minutes, and when those are used up it costs money.

### Steps by hand

Where a project opens and its automated tests fail only because a value in their own data is hidden, the tests can't say whether the project is usable in the sandbox. For such projects somebody wrote down what a person would type who uses the project and works on it, 3 to 6 commands each, in `tools/live-projects/byhand/PROJECT.json`:

```
{"project": "trurl", "used_for": "takes URLs apart and changes them",
 "steps": [{"do": "Change the port", "run": "./trurl --url https://example.org/a --set port=8080", "look_for": "https://example.org:8080/a"}, …]}
```

- **To start such a run** push to `claude/bench` with `[by hand]` in the last commit's message. Only the projects with such a file are opened: without the proxy, with it, and with nothing prepared (`--mode=bare`); with `[setup]` in the message too, the three ways of `[setup]`. On your own computer: `BY_HAND=true PROJECTS=tools/live-projects/repos.json python3 tools/live-projects/run.py SRC OUT PROJECT`.
- **After the recipe's steps**, in the same container and with the server still up, each command runs once, for 5 minutes at most. Nobody answers at the console, and one that fails stops nothing. They count for nothing in whether the project opens; where it doesn't open they don't run.
- **The result** has to be read by somebody, the three ways beside each other: `by_hand` in `bench.json` has for each command what it wrote (of more than 20,000 characters the first and the last 10,000), its exit code, and what the console said meanwhile. The table on the run's page only counts those that ended with 0.
- **In the job's log** this result stands packed (`base64 -d | gunzip`), because GitHub hides there what looks like a secret: between `=== rplive result WORD PROJECT-proxy begin ===` and `… end ===`. WORD is new for each job and stands in its log as `MARK=WORD` before the project is fetched: a project can print such lines too, but not with that word.

## What a rule does to a project, without a sandbox

`tools/census` says for a project on disk what the sandbox would have otherwise than its user: each hidden place with its line before and after, the rule behind it, and where the value was learned if that is another file; the files that are left out, and why; the names that are changed. It needs no Docker, runs nothing of the project and writes nothing into it. The markers are the same in each run, so `diff` shows what a changed rule does:

```
go run ./tools/census PROJECT_DIR before.tsv
# change the rule
go run ./tools/census PROJECT_DIR after.tsv
diff before.tsv after.tsv
```

`-mode paranoid` does the same for that mode. The values are written out: use it on projects whose secrets anyone may read. Use a clone, with the `.env` that a user has in it: a value that stands there is hidden wherever else it stands. A tarball from GitHub has no `.env`, and may lack more, tests first of all, for a project can mark what stays out (`export-ignore`). A folder without `.git` counts as one where git ignores nothing, and there folders of packages and caches (`node_modules`, `venv`) are left out even if the project's repository has such a one of its own.
