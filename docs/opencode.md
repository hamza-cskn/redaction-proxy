# OpenCode in the sandbox

OpenCode's server and every tool it runs live in a sandbox that holds
markers only, never real values. The stock OpenCode TUI runs outside of it, in
a container of its own or on the host, and shows real values. The proxy is the
only part that holds both: it sits between the TUI and the server, between the
sandbox and the LLM vendors, and between the sandbox and everything else.

```
you ── redactproxy tui              (stock OpenCode TUI, in a second window)
       redactproxy launch           (console: alarms, approvals; Ctrl-C stops)
              │ the UI face's port only
proxy ── UI face ───────────────► sandbox: opencode serve (OpenCode 2.2.7)
  real workspace  ⇄  projection volume (markers only) = /workspace
  vendor face  ◄── the sandbox's LLM traffic
  gateway, DNS ◄── everything else the sandbox dials
```

## Running it

```
cd your-project
redactproxy          # in a terminal the same as: redactproxy launch
```

It needs Docker and a [key for a model](#the-models-key), and no flags:

- **The folder you are in** is what the sandbox works on: `cd` into the
  project first. Your home directory, what holds it, a system folder, a
  folder with one of the proxy's own directories in it and a repository of
  another user that your git doesn't trust yet are refused, in one
  sentence that says what to do. One that is hardly a project (Desktop,
  Downloads, where programs keep their settings, three repositories or more
  side by side) is asked about, and the answer is no unless you type yes;
  that is remembered, and `-any-folder` says it beforehand. git works in the
  folder you start in only, not inside repositories that lie in it: to work on
  one of them, `cd` into it and start there. The launcher says so.
- **The store key** is made on the first launch and kept in the macOS login
  keychain, in the Linux secret service where `secret-tool` is installed,
  and otherwise in `~/.redactproxy/store-key` (mode 0600). One key serves
  all your projects. `REDACTPROXY_STORE_KEY` (64 hex characters) in the
  environment goes first, if you'd rather keep it yourself.
- **The policy** is the public package registries
  ([default-policy.json](../deploy/default-policy.json)) until you give
  your own with `-policy-file`. Two of them keep files on a host where
  anybody can put some, and redirect to it: `proxy.golang.org` for a large
  module (`storage.googleapis.com`), `services.gradle.org` for Gradle itself
  (GitHub). The proxy follows these redirects in the sandbox's place, which
  can't reach those hosts: only for a plain download without a login or a
  value in it, over HTTPS, to an address of the public internet. Nobody
  else's redirect is followed.
- **Hosts of fonts and libraries are open for downloads:** `fonts.googleapis.com`,
  `fonts.gstatic.com`, `fonts.bunny.net`, `cdn.jsdelivr.net`, `api.cdnjs.com`, `cdn.sheetjs.com`,
  `registry.npmjs.com` and `packagist.org`, the `downloads` of the default policy.
  A program there may ask for something (GET and HEAD, over HTTPS) and send nothing:
  a POST, an upload or a WebSocket gets a 403 that says so, until you type `allow`
  with the host. A policy file of your own has them only if you write them there.
  Files that these hosts name on others stay closed: cdnjs' own
  (`cdnjs.cloudflare.com`) take an `allow`.
- **GitHub is open for downloads that need no login**, and your account there
  is never used. `"public_github": true` in the policy says so: the default
  policy has it, one of your own only if you write it there. Open are a
  release's files, archives of a repository (Composer installs from them), raw
  files, what an installer finds the latest release by, and `git clone` and
  `git fetch` over HTTPS. GitHub keeps some of these on another host; the proxy
  follows it there. Such a request may have what a download needs and nothing
  else: a login, a cookie, a token, a header that the proxy doesn't know, a
  body that isn't git's, a value of yours or its stand-in, and it is refused. So
  is everything else at GitHub (pages, issues, gists, GraphQL, uploads, a push,
  a private repository), until you type `allow github.com` or `allow
  api.github.com`: then your rule decides about it, and the downloads go on
  working. The answer is a 403 that says so. A question to `api.github.com`
  without a login gets GitHub's own 404 with the same words, since GitHub tells
  such a client too that what isn't public isn't there: a tool that can do
  without the answer goes on then, and ends at a 403. What comes back is searched for your values as a registry's package
  is, but what git reads arrives as it is: one that is public there already
  isn't hidden in a clone. What a malicious package still can do is fetch code
  from there, as it can from npm, and spell something out by what it fetches:
  GitHub sees the path of each request, everybody sees how often a release's
  file was downloaded, and a repository's owner how often it was visited and
  cloned. npm and PyPI count downloads too.
- **A file that isn't text** (a font, a library, a browser for the tests) can't
  be redacted. From a host in `allow` it comes in where everybody gets it: over
  HTTPS, from a host whose addresses are all of the public internet, for a GET
  that says which file it wants and nothing else. With a login, a cookie, a
  query (an address can be signed in one), a header that no download needs or a
  value of yours in the request it stays out, and so does a part of a file; the
  console says so. What comes in is searched for your values, an archive of up
  to 64 MB inside too, and ends at the first one. This can let in a secret that
  the proxy doesn't know, where a server isn't for everybody and doesn't say so:
  it has a public address and lets in whoever comes from your company's network,
  or the address of the file is known to you alone. List such a host under
  `data_hosts` in the policy file, and no such file comes from there.
- **The workspace's secrets** (what `discover` finds, below) go into the
  encrypted store before the sandbox starts, matched like declared values,
  each with the file it was found in. No file holds them in clear.
- **Every file is gone through before the sandbox starts.** In a large
  repository that takes minutes: the launcher says every ten seconds how far
  it is, and gives up only when nothing has moved for ten minutes.
- **Your credential files** are looked for at their standard places:
  `~/.kube/config`, `~/.npmrc`, `~/.netrc`, `~/.docker/config.json` (when it
  holds a login itself), `~/.aws/credentials`, `~/.aws/config`,
  `~/.config/gh/hosts.yml`, `~/.m2/settings.xml`, pip's `pip.conf`,
  `NuGet.Config` and `~/.ssh/known_hosts`. By default none is used, and the
  first launch that finds them says so in one line. With
  `-home-credentials` the launcher lists them with the hosts each names, the
  sandbox gets scrubbed copies at the same places in its home, and those
  hosts are added to this project's `allow`. That is remembered; a file
  that later names a new host is left out until `-home-credentials` again. Of
  `~/.kube/config` only the current context goes, with its cluster and
  user: the other clusters never leave the host. A kubeconfig the launcher
  can't split with certainty (JSON, flow style) is not offered. Hosts the
  files don't name (AWS's endpoints) still need your `allow`.
- **What you set once is remembered** per project, in `launch.json` of the
  state directory (`~/.redactproxy/<project>`): the policy file, mounts,
  `-env` names, SSH keys, images, port, and the hosts you allowed on the
  console. Paths and names only. A flag given again replaces its saved
  value; `-forget` starts anew.
- **The images** are made at the first start, from files inside the program:
  the sandbox's (a small Debian with OpenCode and the tools below: some
  minutes, about 2.5 GB, once) and the proxy's, of the very program that runs,
  so that the two always fit. The launcher says which part it is at. A build
  that was cut off goes on where it stopped, and a host that is out of reach
  or refuses is named with the reason. A new version of the program makes the
  proxy's image anew and removes the one before. `make images` makes both
  beforehand. Docker is told to pack them with zstd, which takes much less time
  than its default, gzip.
- **The project's languages and tools** come by themselves. The image has
  Node.js 24, Python 3.11 and a C compiler. What more a project needs, and in
  which version, the launcher reads from the files that say so: `go.mod`,
  `Cargo.toml`, `rust-toolchain.toml`, `pom.xml`, `build.gradle`, `*.csproj`,
  `global.json`, `composer.json`, `Gemfile`, `mix.exs`, `.python-version`,
  `pyproject.toml`, `.nvmrc`, `package.json`, lock files, `.tool-versions`,
  `mise.toml` and the project's own Dockerfiles. With them come the system
  libraries that its packages are built with (`libpq-dev` and the like).

  ```
  This project needs Go 1.26 and pnpm 8: the sandbox gets them, once, about a minute.
     1 of 2  Go 1.26: 8 s
     2 of 2  pnpm 8: 4 s
  ```

  They are files of Docker's own images and Microsoft's, packages of Debian's,
  and exact versions from npm and PyPI. Projects that need the same share
  them, and images that nothing uses any more are removed. A file that the
  agent writes while the sandbox runs counts from the next start on. What
  can't be brought is left out: the sandbox opens without it, and a line says
  what is missing and why. Only version numbers of the project's files get
  into the build, never text; the most that a hostile project can cause is
  2 GB of downloads. `-no-tools` switches this off and is remembered,
  `-no-tools=false` switches it on again and tries once more what went wrong.
  With an image of your own (`-sandbox-base`) it is off.
- **The port** is 7100, or the next free one; the project keeps it.

More flags:

- **`-env NAME`** (repeatable) gives the sandbox a variable of your shell,
  scrubbed like the lines of `-env-file`.
- **`-declared-domains corp.example,…`**: every name under these domains
  is a secret, in the launcher's scrub and in the proxy.
- **`-kube-context NAME`** also reads that context's Secrets into the store
  as declared values, with your `kubectl`, for this launch.
- **`-sandbox-dockerfile FILE`** adds your Dockerfile lines (`RUN`, `ENV`,
  `COPY --from=IMAGE`) to the image the launcher builds, as root, after the
  proxy's CA is installed: what the project's files don't ask for (terraform,
  az, gcloud), or another version of a language than they name. A language that
  your lines bring isn't brought a second time. `FROM` is refused. The lines
  run at build time with Docker's own network and stay in the image:
  no secrets in them. Behind a company's proxy they have the one of Docker's
  own settings (`proxies` in `~/.docker/config.json`), and a CA of that network
  is theirs to bring. Java and Node.js they bring trust the proxy's CA; to
  `NODE_OPTIONS` you set here or with `-env` the launcher adds
  `--use-openssl-ca` for it, and Node.js refuses `--use-bundled-ca` next to
  that.
- **`-sandbox-memory 16g`** raises the sandbox's memory limit, 8g by
  default. The sandbox also stops at 4096 processes and threads, and at
  one CPU less than the machine has: a fork bomb or a runaway build ends
  there, and the proxy and your machine go on.

### What the start asks

A project's own files often say what it needs that is closed. The launcher
reads them before it builds anything, and asks once, about all of it:

```
Before the sandbox starts. This project's files ask for things that are closed:

Hosts to download from. Open, a program in the sandbox can download from one (GET, over HTTPS) and
send nothing there.
  1  maven.example.org     a Maven repository in build.gradle

Settings files that git ignores, so the sandbox doesn't have them. Open, the agent gets one as it gets
your .env: its secrets are stand-ins, and what the agent changes in it reaches your file.
  2  paperless.conf        beside its template paperless.conf.example

Databases on your computer. Open, the agent can read and change what is in there, whichever project it
belongs to. With an administrator's login it can also run programs on your computer.
  3  localhost:5432        (PostgreSQL) in .env

If you didn't write these files and don't know a name, leave it closed: "redactproxy setup" asks again.
Open them?  y: all   1 3: only these   Enter: none
```

- **Enter opens nothing**, and everything is as it was before this question
  existed: when the project needs one of them, the console says what was
  refused and what to type.
- **The answer is kept** for the project, in `launch.json` outside the
  project's folder, the no too. A later start asks only about what is new, and
  says in one line what you set up. `redactproxy setup` shows what is open,
  asks again about all that is closed, and takes back what you name;
  `redactproxy setup -show` only shows. Stop the sandbox first: a running one
  has its answers.
- **Where nobody can answer** (a pipe, a script), the lines are printed, all of
  it stays closed, and the start goes on.
- **A file opens nothing.** A line is a name, the file that has it, and the
  launcher's words. At most twelve of a kind are asked about at one start.
  A line whose file changed while an agent worked in the project stands under
  "Written or changed while the agent worked", and `y` leaves it closed: only
  its number opens it. Read those before you type one.

**Which hosts.** Those that a package file names where it says where packages
come from: an index in `uv.lock` and `pyproject.toml`, the registry of
`yarn.lock`, a repository in `pom.xml`, `build.gradle` and `settings.gradle`,
the provider of `libman.json`. One is opened for downloads only, over HTTPS:
nothing can be sent there. A host that a download is redirected to, or that a
tool has built in, no file names: it shows on the console as before, with
`allow HOST`.

**Which settings files.** A file that exists in your folder and git ignores,
which a `.gitignore` of the project names by its own line (`/paperless.conf`,
not `*.conf`) and whose name reads as settings, or which has a template of the
project beside it (`configuration_example.py`, `app.example.ini`). Text of at
most 256 KiB, no link. It is read by the rules for a `.env`: a value under any
name that says secret is a stand-in. **Settings that are code**
(`configuration.py`, `mikro-orm.config.ts`) keep their code, because a stand-in
in the place of every value would stop it from running, and each of their
values is judged as a `.env`'s is: every string, also in a list, under a name
inside other names, as an argument, and in a line that is commented out. One
that stands under a name that says secret is hidden, and so is every value
that looks random, whatever it is called. The path of a module, a host, a time
zone and a name that is looked up in the environment stay as they are. **What
shows now:** in `default` mode, a weak password in such a file under a name
that says nothing (`MAGIC = 'kedi12'`), or as a bare argument
(`connect('shop', 'kedi12')`). In `paranoid` mode such a file is read as a
`.env` as a whole, and the code may not run with it.

**`redactproxy.json`.** What no file of the project's tools names, the project
can list in `redactproxy.json` at its root, and so can the agent when it finds
out what is missing:

```json
{
  "downloads": ["cdn.npmmirror.com"],
  "allow": ["api.staging.example.com"],
  "ignored_files": ["config/local.yml"],
  "show_real_values_in": ["demo/seeds/", "e2e/*/users.sql"]
}
```

The file proposes and opens nothing: its entries are lines of the same
question at the next start. `allow` is what typing `allow HOST` opens, sending
too. `show_real_values_in` are paths whose files the agent reads **as they
are, with the real values in them** (it hides nothing from the agent, the
opposite of an ignore list): see ["Test files are read as they
are"](#test-files-are-read-as-they-are). They are asked about last, with the
number of files of each; a yes counts while the file still has the path, and
never in `paranoid` mode. Nothing else can be asked for there, and it has no
place for a reason: a key like `"uninspected"` is named and left out. When the
file changes while the sandbox runs, the console says what it now proposes;
none of it is open before you have answered the next start's question, and
what an agent wrote opens by its number only.

### OpenCode's window

When the sandbox is ready the launcher opens OpenCode in a second window: a
split where the console runs in tmux or screen, a window of iTerm2 or macOS's
Terminal, of `$TERMINAL` or another terminal program on Linux, a tab of
Windows Terminal in WSL. Where it can't (a login over SSH without tmux, say),
it prints the line to type: `cd ~/webapp && redactproxy tui`, or the command
with the program's full path where a shell doesn't find this very program by
its name. `-no-window` leaves it to you, and is remembered. When you close OpenCode, that window offers to open it
again. `redactproxy tui`, in the project's folder, opens it at any time.

The two windows stay apart on purpose. What the proxy asks has to be seen, and
in OpenCode's window the agent has a say in what stands there.

- **OpenCode comes from the sandbox's own image,** in a container that is
  thrown away with the window. So its version always fits, and nothing has to
  be installed. That container has no workspace and no secret but the UI
  face's password; it is read-only, has no capabilities, and reaches the UI
  face and nothing else ([network.md](network.md)). It is no program in the
  sandbox (`docker exec`): the agent could change what that shows.
- **Its settings are the project's:** the model you picked, the theme and the
  prompts you typed lie in `~/.redactproxy/<project>/tui` until `reset`. Your
  own OpenCode configuration isn't read.
- **Copying:** OpenCode hands the copied text to the terminal program (OSC 52).
  kitty, WezTerm and Windows Terminal take it, iTerm2 if its settings allow
  it, macOS's Terminal and GNOME's don't. There, hold fn (macOS) or Shift
  (Linux) while you select, and copy as usual.
- **`redactproxy tui -host`** runs the OpenCode that is installed on your
  computer, with your own settings and clipboard. It must be the sandbox's
  version (2.2.7): the UI face knows that version's requests and refuses
  others.

### The model's key

A key in the environment goes first: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
`GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `XAI_API_KEY`, `OPENROUTER_API_KEY`,
`CLAUDE_CODE_OAUTH_TOKEN`; several work side by side. Then one that is kept in
the keychain. With neither, the launcher asks, and shows nothing of what you
paste: the key alone, or `NAME=key`. The question says where each maker gives
you one. It tells the maker by the first letters, or asks for it.

Then it offers to keep the key, for all your projects, in the macOS login
keychain, in the Linux secret service (`secret-tool`), or, in WSL, locked by
Windows. Where there is none of these it keeps nothing, and prints the `export`
line. The key is never in a log, nor readable in a file. `redactproxy key forget`
takes it out again.

**In WSL** Windows locks the key for your Windows account (DPAPI), and the locked
form lies in `~/.redactproxy/model-key.dpapi`, which only your Linux user can
read. The launcher starts `powershell.exe` for that; the key goes in and out by
standard input and output. With `secret-tool` installed, that is used instead.
- **It protects** the file itself: whoever has a copy of it, from a backup, a
  stolen disk or another account, can't open it without your Windows account.
- **It doesn't protect** against programs that run as you: any program of your
  Windows account can have Windows open it, and so can any in WSL that can read
  the file and start `powershell.exe`.
- **The sandbox** can't: it has neither the file nor WSL's way to Windows. That
  way is a socket in `/run/WSL`, and none of the computer's folders is in there.
- **When Windows can't open it** (no `powershell.exe`, Windows programs switched
  off for WSL, another Windows user, a damaged file, no answer in 30 seconds) the
  launcher says so and asks for the key as before. The file stays until you
  forget the key or let a new one take its place.

The store's key is never asked for, so it isn't kept this way: in WSL without
`secret-tool` it is the file `~/.redactproxy/store-key`.

The sandbox has the key's marker only. The console says so when the maker
doesn't take the key.

### When something is missing

`launch` looks before it starts, and says everything at once, each with one
line to type: Docker isn't there, isn't running (on macOS it offers to start
Docker Desktop), or your user may not use it; rootless Docker or Podman; no
Compose or buildx; too little disk for the images; a folder the sandbox can't
have. `redactproxy doctor` does the same and tries what takes longer: a network
of the sandbox's kind, whether a container sees the project's folder, and
whether one reaches the model's maker. `redactproxy doctor -computer` looks at the
computer alone, not at a project: the installer ends with it.

The files of the state directory are written beside their place and then put
there, so a full disk or a power cut leaves the old one whole. One that can't be
read all the same is made anew where nothing is lost by it, and the launcher
says so; where the store or your settings are lost, it names the command that
goes on without them.

What fails later is one cause and one remedy too. All that Docker and the proxy
said of it is in `~/.redactproxy/<project>/launch.log`; the proxy's log never
holds a value.

### Stopping, and starting over

Ctrl-C in the console's window stops everything, and so does closing it;
`redactproxy stop`, in the project's folder, does it from another window. The
agent's sessions stay for the next start. `redactproxy reset` removes the
sandbox with its sessions, settings and store, after a question (`-yes`: none);
your project and the images stay. It is also the way out when the store key was
lost or changed: the store can't be opened with another one. An older redactproxy
refuses a store that a newer one wrote: it would take the stand-ins it doesn't
know for the sandbox's own text and write them over your values.

**What the sandbox wrote and your disk didn't take** (it is full, a directory is
read-only) isn't lost with the stop. The last line names the files and why; they
stay in the sandbox's volume, and the next launch writes them, and says so. Of a
file that you changed or deleted in the meantime yours stands, and the sandbox's
version goes to `state/conflicts`. Which files these are is in `state/left`, in a
list that has its room on the disk from the start on. If it can't be written all
the same, the console asks before it stops ("Stop anyway? [y/N]"; without a
terminal it doesn't), and the next launch sets aside whatever differs from your
project. A launch that can't set a file aside ends, and names it: it would delete
the only copy. `redactproxy reset` says what goes with it.

One thing outlives a reset: the values that the agent put where no rule finds
them, a password that went from `MYSQL_PASSWORD:` into the arguments of a command,
say. They are in your files, and only the store knows them there. `reset` takes them
over into a new one by itself and says how many there are; `-forget` drops them
too. **Where the store can't be opened, they are lost with it, and the next sandbox
reads them.** `reset` says so before it asks. Then look at what the agent changed
(`git diff`) and declare such a value (`-declared-file`).

So does what the store knows of servers: an address that the sandbox wrote doesn't
count as yours after a reset either (see "Password and host side by side"), unless
you say `-forget`.

### With a Claude subscription (Pro, Max)

OpenCode's **Claude Agent** provider runs Claude Code, which uses the
subscription. Claude Code runs in the sandbox (pinned, 2.1.323) and holds
the token's marker; the proxy holds the token.

```
claude setup-token                       # on the host; prints a long-lived token
export CLAUDE_CODE_OAUTH_TOKEN=…         # the token it printed
redactproxy launch -workspace . -policy-file policy.json
```

In the TUI: `/connect`, **Claude Agent**, then a model under Claude Agent in
`/models`.

- **The token goes to the model only.** The vendor face sends it as a
  Bearer token to `api.anthropic.com`, to `POST /v1/messages` and
  `/v1/messages/count_tokens`. Any other path is refused: the token reaches
  more of your account than an API key does.
- **Claude Code makes no other call.** Telemetry, error reports, update
  checks and account lookups are switched off; the gateway refuses
  anything else it dials.
- **No login in the sandbox.** `claude auth login` there isn't needed and
  wouldn't work; `/connect` only tells OpenCode to use the token.
- **Terms:** Anthropic allows a subscription in the unmodified Claude Code
  binary only. The binary is unmodified, but the proxy sets its auth header
  in transit. Whether that is within the terms is not settled; the risk is
  your account's.

**What the sandbox has:** OpenCode 2.2.7, Claude Code 2.1.323, kubectl
1.37.2, Node.js 24.22.3 LTS with npm, Python 3.11 with pip and venv, gcc and make
(build-essential), git, ssh, ripgrep, curl, wget, jq, zip, unzip and xz;
helm 4.2.2, gh 2.95.0 and the AWS CLI v2 once their hashes are pinned in
[opencode.Dockerfile](../deploy/opencode.Dockerfile) (an unpinned one is
left out). Git
in the workspace runs in the proxy on the real repository; fetch, pull and
push go to the remotes it had at the start ([git.md](git.md)). uv is 0.13.17.
pnpm and yarn come through Corepack: the first use fetches the version that
`packageManager` in `package.json` names, or else pnpm 11.24.0 and yarn
1.22.22, from npm's registry. Installs need the registry in `allow`, and the
default policy has them: `registry.npmjs.org` for npm, pnpm and yarn,
`pypi.org` and `files.pythonhosted.org` for pip and uv. A project that wants a
newer Python than 3.11 gets one from uv once you type
`allow releases.astral.sh` on the console.

### The console

The window `launch` runs in. Alarms and notices appear there, never in
OpenCode's. It is quiet until something needs you:

```
00:48:13 ALARM  #4 [files] known value written to a file: a password value, first found in the file .env, by the rule discover; path=colour.txt; taken to the real disk as its marker. "show 4" prints the value, "fp 4" says it is no secret (marker 77bd…)
00:48:32 NOTICE [gateway] a connection from the sandbox was blocked: the destination is not in the policy's allow list; destination=fonts.googleapis.com:443; to allow it, type: allow fonts.googleapis.com

QUESTION 0: may the agent send your secret STRIPE_API_KEY (in .env) to registry.npmjs.org?
It looks like a Stripe key: those belong to api.stripe.com, not there.
  deny 0     if you are not sure: it stays here, and you are not asked again
  approve 0  only if it belongs there: it may go now and at later starts
Nothing was sent yet. Type one of the two here and press Enter.
```

- **A question** comes when a secret is to go where the proxy doesn't know it
  belongs, whichever part of the proxy holds it: an HTTP request, a client
  certificate, a signed request, a database login, a git push. The agent
  doesn't wait: it is told that you are asked. It names the secret as your
  project does, says what is known of the place, and never holds the value
  (`show approval 0` prints it).
- **`approve N`** lets that secret go to that place, in that part of a request
  (as the login, in a header, the address, the text), at later starts too.
  Then tell the agent to try again. **`deny N`** keeps it here: the agent is
  told no, and you are not asked again until the sandbox stops. The last word
  counts: `deny N` takes an approval back, `approve N` a denial, and `list`
  shows both. A number stays its question's own. If the answer can't be saved,
  as on a full disk, it says so: the next start doesn't know it then.
- **Nothing else decides one**: not Enter, not `yes`, not the agent asking
  again and again. `approve` without a number only says what to type, with one
  question open too: it could be another by then than the one you read.
- **What the sandbox chose doesn't speak to you.** A file and a variable are
  named only if the file last changed while no sandbox ran; of another it says
  "from a file that changed while the agent could write". Of a long host name
  you see the end, which says whose it is, and nothing before a part that holds
  one of the two answers. In the other lines an answer in the name of a file or
  a host reads `(misleading)`.
- **More than three questions at once** are two lines each, and from the
  eleventh on they show in `list` only.
- **A line never holds a value**, or a part of one: the terminal may be on
  a shared screen. It says what happened, the value's type, where the value
  was first found (the file or host, and the rule), and what the proxy
  did. `#4` is the line's number.
- **The same thing is said once.** An event that repeats (the same value,
  for the same reason, in the same file or toward the same host) is
  counted, not printed again; `list` shows the count. Anything that
  differs is a new line. The proxy's log has every one.
- **`show N`** prints the value of line `#N`, so you can judge it; `show
  approval N` that of a waiting request, `show MARKER` that of a marker or
  a stand-in, as the sandbox's files and the agent show it (`show
  e3fa9c01b2d47@redacted.example.com`); a marker's ID will do. A value over
  8 KiB isn't kept: `show` says where it was found.
- **`fp N`** (or `fp MARKER`, or the stand-in: `fp 198.19.136.180`) says
  the value is no secret, for good: it
  leaves the dictionary, is not hidden again, from the sandbox and the
  model either, and its markers stay as they are. It works on anything a
  detector or `discover` found, a short password from `.env` too, and on a
  value over 8 KiB, as it stands where it was found. The pieces of a long
  value that other text has go with it. A value
  of your `-declared-file` is refused: take it out of the file and start
  again. A vendor's key is refused. A line about a marker the sandbox
  wrote offers `show` only: the sandbox holds a marker of every secret,
  and nothing in such a line says the value is none. The one that says a
  value is hidden there from now on, or everywhere, offers `fp`, which takes
  that back (see "A known value in clear").
- **`list`** shows the questions that wait, what you denied and allowed, and
  the lines about values.
- **`allow HOST[:PORT]`** opens a destination on the running proxy: what a
  policy's `allow` entry may be (`github.com`, `*.example.com`,
  `git.internal:22`, `10.1.0.0/16:8080`), checked the same way. It adds an
  `allow` entry and nothing else: `uninspected`, `passthrough` and the rest
  stay as the policy file says, and Anthropic's hosts stay closed. It is
  remembered in the project's `launch.json`, and the next launches add it
  to the policy they start the proxy with; your own policy file is never
  written to, and `-forget` drops what was remembered. Where it can't be
  remembered, the answer says so and names the line for your policy file.
  The sandbox's image is built at launch: git over SSH to a host allowed
  this way goes over HTTPS only from the next launch on.
- **`allow HOST:PORT`** opens a database, for its protocol alone, where the host is
  your own computer, the port is the usual one of a database (5432, 3306, 6379) or
  the start named it. **`deny HOST:PORT`** closes it, and **`databases`** lists them
  (["A database on your own computer"](#a-database-on-your-own-computer), ["A
  database on another server"](#a-database-on-another-server)). `launch.json`
  remembers what you opened, as above.
- **A blocked connection** is told once per destination and reason in ten
  minutes, of 64 destinations at most in that time, with the true reason:
  not in `allow` (with the command that allows it), not HTTP or TLS toward
  a host that isn't `uninspected`, one of Anthropic's hosts, an address the
  proxy never connects to. A name is printed as the sandbox asked for it,
  cut to 100 characters, with nothing but the characters of a name; a name
  that stands for a value of the store shows as its stand-in. The log has
  every block, the name hashed. What the self-test dials at the start is
  not printed.
- **Several blocked hosts at once** are one line. A build that looks up a
  certificate asks for eight at a time, and mostly doesn't need them:

  ```
  12:27:09 NOTICE [gateway] connections from the sandbox to 3 hosts were blocked: they are not in the policy's allow list; destinations=crl3.digicert.com, s.symcb.com, www.microsoft.com; to allow one, type: allow HOST
  ```

  The proxy can't know whether something fails without a host, so the line names
  every one, at most five seconds after the first. `redactproxy audit` has each
  with its time and port. Only hosts with a public name, on port 80 or 443, that
  are blocked for no more than that `allow` doesn't hold them are told this way.
  A question, an alarm, an address, an internal host name, a name that stands for a
  value of the store, another port and a request that isn't a download have a line
  of their own, at once.
- **A file that was held back** is one line per host, in the same measure. A
  binary or an archive can't be redacted, so from a host in `allow` it stays
  out unless everybody gets it there ([Running it](#running-it), the policy), and
  `allow` can't change that: the line names the list of the policy file that
  does, `registries`. The sandbox hears it too, as a 502.
- **A host that can't be reached** is named with the reason, in the same
  measure: its name isn't found, it doesn't answer, its certificate isn't
  trusted. The sandbox hears the reason too; in the log the name is hashed.
- **`resume`** lifts a freeze, where one is configured.
- **Desktop notifications** come for each alarm line and each question, unless
  more than three wait: `notify-send` on Linux, `osascript` on macOS. Without
  either, nothing is lost: the console has the line. In tmux and screen, where
  the console shares its window with OpenCode, a question says which keys lead
  to it.

### The audit trail

The proxy writes what it decided to `audit.ndjson` in the project's state
directory (`~/.redactproxy/<project>`, 0600), one JSON line per event, and
the next launch goes on with the same file:

```
{"seq":12,"time":"2026-12-18T09:14:03.2Z","prev":"4f1c…","event":"destination_blocked","face":"gateway","host":"api.stripe.com","port":443,"reason":"not allowlisted"}
{"seq":13,"time":"2026-12-18T09:14:09.8Z","prev":"a07e…","event":"policy_allow","entry":"api.stripe.com","by":"user"}
{"seq":14,"time":"2026-12-18T09:14:11.0Z","prev":"91d2…","event":"secret_swapped","face":"egress","host":"api.stripe.com","port":443,"marker_id":"77bd…","type":"token","position":"auth"}
```

- **The events:** `session_start` and `session_stop`; `destination_allowed`
  (with the `allow` entry that let it through) and `destination_blocked`
  (with the reason), for every connection the gateway takes, and once in a
  run for a host that a registry's or GitHub's redirect led the proxy to (the
  entry is who sent it on) and for each host of GitHub's that the sandbox
  downloaded from (the entry is `public_github`; a request there that is no
  such download is a `destination_blocked`);
  `approval_asked`, `approval_granted` and `approval_denied`;
  `secret_swapped`, a marker put back for its value toward a host (HTTP,
  and the PostgreSQL, MySQL and Redis logins); `false_positive` (`fp`);
  `policy_allow` (`allow`) and `policy_deny` (`deny HOST:PORT`). `files_shown_as_is`, once
  at the start: how many test files and approved files the agent reads as they
  are (`"entry":"tests:412/approved:38"`). `"by":"user"`
  marks what you decided at the console.
- **A line never holds a value.** It has a marker ID and the value's type,
  a host, a port, the field, and the proxy's fixed phrases; no body, no
  path, no query. A host or an `allow` entry that is a value of the store
  is written as its marker, with nothing but the characters of a name, cut
  to 100.
- **`redactproxy audit`** prints the last 50 events of the project in this
  directory, one line each (`-n 0` prints all). **`redactproxy audit
  -verify`** checks the chain: each line holds its number and the SHA-256
  of the line before it, so a line changed, taken out or moved is found,
  and the answer names the first one. Nothing signs the file: lines cut
  off at its end, or a file written anew whole, are not found.
- **Not in it:** git pushes and their remotes' logins (the git endpoint),
  SigV4 signing, client certificates, the vendor face's keys,
  `redactproxy approvals` on a stopped sandbox, and `show`.
- **The file is never rotated.** Every connection is a line, about 250
  bytes: a session with many installs makes megabytes. Delete or move it
  between launches if it grows; the chain starts again with the new file.

### kubectl

Say yes to `~/.kube/config` when the launcher asks: the sandbox gets the
current context, and the cluster's server goes into `allow`. Or give a
kubeconfig yourself, whole, with the API server in your policy's `allow`,
port included (`"k8s.example.com:6443"`):

```
redactproxy launch -mount ~/.kube/ro-config:/home/sandbox/.kube/config
```

- **The copy is the sandbox's own.** A credential file for the sandbox's
  home is copied in when the sandbox starts, so kubectl can write it
  (`kubectl config set-context --current --namespace=…`) and its cache.
  The next launch writes it afresh.

- **The token:** the sandbox's copy of the kubeconfig holds its marker. It
  is bound to the server of the cluster its context names, and to no other
  (two clusters in one file don't share tokens); toward that server, in
  the `Authorization` header, the gateway puts the real token.
- **TLS:** the sandbox's copy has no `certificate-authority-data`; kubectl
  trusts the proxy's CA from the system roots. The proxy checks the real
  server against the cluster's CA from the real kubeconfig.
- **JSON only:** the gateway takes protobuf out of kubectl's `Accept`
  header, so every answer is JSON and is redacted. Secrets come back with
  their values as markers, base64 layers included (two levels: a
  `dockerconfigjson` is redacted).
- **Client certificates:** a user's `client-certificate-data` and
  `client-key-data` become a stand-in pair in the copy, signed by the
  proxy's CA and useless outside. When kubectl presents it, the proxy
  presents the real certificate upstream, only to the server of the
  cluster the user's context names, and only if that server asks for the
  real certificate's issuer or names none (k3s names none).
  Toward any other host nothing is presented and the use waits on the
  console (`list`, `approve N`), per host. The
  same goes for a client certificate and its key in one mounted PEM or
  JSON file, which names no server: every host needs an approval.
  Stand-ins are made only for mounted files, never in the workspace.
- **Works:** `get`, `describe`, `logs` (also `-f`), `auth can-i`,
  `api-resources`, and `exec` and `attach`, whose streams go over
  WebSocket and are redacted as text. `cp` and `port-forward` work only
  toward hosts in `uninspected`. In what a command or a pod prints every
  version of four numbers is an address (see "A known value in clear").
- **Exec plugins:** an EKS kubeconfig whose user runs
  `aws eks get-token` (the `exec` entry) works when the kubeconfig and the
  AWS credentials are mounted: the AWS CLI signs with its marker, the
  proxy re-signs toward AWS ([live-aws](../tools/live/README.md)). Other
  exec plugins (GKE, kubelogin) are not covered by a test.
- **Helm** works (`upgrade --install`, `get values`, `history`, upgrade
  and rollback of a release installed outside the sandbox): the cluster
  keeps the real values in every revision, the sandbox reads markers
  (`make live-k8s`).
- **Doesn't:** SPDY upgrades are refused (kubectl falls back to
  WebSocket; old clients fail); a client certificate given by path
  (`client-certificate:`), encrypted, or in a form other than PEM PKCS#8,
  PKCS#1 or SEC 1 (it stays a marker and the line is left out).
- **Use a read-only account.** There is no Kubernetes request policy: the
  agent can do whatever the token allows.

### More directories

A sibling repository, a shared library folder, another part of a monorepo:
give each as a mount, with the path the sandbox has it at:

```
redactproxy launch -mount ../shared-lib:/mnt/shared-lib
```

- **Given as the workspace is:** a projection of its own, never a bind
  mount. Secrets in its files are markers in the sandbox, edits are merged
  back into the real files, deletes go to `state/trash` (under
  `mnt/shared-lib/`), and its `.env` and settings files are searched for
  secrets at launch. The console names its files by the sandbox's path.
- **Remembered** with the project's other mounts; a `-mount` given again
  replaces them all.
- **Refused:** your home directory or anything that holds it, a system
  folder, the proxy's own directories, what holds one and any file of them, a
  directory that overlaps the workspace or another mounted
  one (two projections would write the same files), a linked worktree, a
  repository of another user that your git doesn't trust yet.
  In the sandbox: a path in `/workspace`, the sandbox's home itself, a
  system directory.
- **Git:** a directory that is a repository is listed by its own git, so
  what it ignores stays out. A part of a repository has no `.git` of its
  own: everything outside the dependency directories is projected. The
  sandbox's `git` works in `/workspace` only.
- **A file** given to `-mount` is a credential file, as before: the sandbox
  gets a scrubbed copy. If it can't be searched for secrets, the launch ends and
  names it, as it does for a variable given to `-env`.

### SSH keys

```
redactproxy launch -workspace . -policy-file policy.json -ssh-key ~/.ssh/deploy_key \
  -ssh-known-hosts known_hosts
```

with the server in `allow` with its port and in `uninspected`:
`{"allow": ["git.example.com:22"], "uninspected": ["git.example.com"]}`.

- **The key stays in the proxy.** The sandbox gets `SSH_AUTH_SOCK`, the
  proxy's ssh-agent: it lists the keys and has data signed, and can't
  read, add or remove one. The key must be unencrypted.
- **SSH is raw TCP:** nothing in it is inspected or redacted, and
  `uninspected` covers every port of the host, its HTTPS too.
- **Host keys:** the sandbox's ssh checks them against
  `/etc/ssh/ssh_known_hosts`, the copy of `-ssh-known-hosts`. Give it the
  lines of the hosts you use only (`ssh-keygen -F git.example.com`): the
  keys go as they are; host names and addresses are scrubbed like a
  credential file, so one the detectors flag (an address, as a rule)
  becomes its marker, enters the dictionary and no longer matches; hashed
  names stay; comments are left out; a line that isn't a host key refuses
  the launch. Without the file, every host is unknown and ssh refuses it:
  there is no terminal to confirm one, and first-use trust (`accept-new`)
  isn't set up, since the connection goes uninspected. The check is the
  sandbox's own: the agent can still turn it off with `ssh -o`.
- **The sandbox's user:** the layer the launcher builds adds a passwd
  entry for the launcher's user ID, which ssh needs.
- **Git over SSH to a host in `allow` without a port** goes over HTTPS
  instead (`git@host:` and `ssh://git@host/`), where the gateway inspects
  it, unless `allow` also lists the host with `:22`. This is set up where
  the sandbox's image has git, i.e. a custom `-sandbox-base`.

`policy.json` lists the hosts the sandbox may reach (`allow`), and those it
may reach uninspected (`uninspected`: raw TCP, passthrough TLS, binary
responses), e.g. `{"allow": ["registry.npmjs.org", "api.stripe.com"]}`.
`downloads` lists hosts that it may only read from, with GET and HEAD.
`"public_github": true` opens GitHub for downloads without a login; leave it
out, or write `false`, and GitHub is blocked like any other host.
`"databases": ["localhost:5432"]` opens databases at each launch, as `allow
HOST:PORT` does on the console ("A database on your own computer").
`"unredacted": ["demo/seeds/"]` names files that the agent reads as they are,
beyond the project's tests ("Test files are read as they are").
Its `mode` is `default` or `paranoid`: in `paranoid` a plain word found
as a password and a guessed value that is also a name in your code are
matched everywhere (see "A known value in clear"), and what the rules
otherwise leave visible by a guess is hidden (see "Paranoid mode").
`redactproxy -paranoid`, or `redactproxy launch -paranoid` with other flags,
turns `paranoid` on for that launch, whatever `mode` the file has, and leaves
the rest of the policy as it is, the default one or yours. It isn't
remembered: the next launch without it has the policy's own mode. The console
says at the start that the mode is on. A sandbox that runs already keeps its
mode: a second launch is refused, with this flag as with another policy file.
Stop it first (Ctrl-C, or `redactproxy stop`). There is no `mode` for a start without
a sandbox: only the command line can ask for that (see "Proxied mode").

A host that is missing shows on the console when the
sandbox dials it, and `allow HOST` there opens it without a restart
([The console](#the-console)); the other lists need the file and a new
launch.

### A database on your own computer

Your files say `localhost:5432`, and the database runs on your computer: you
installed it, or `docker compose up db` started it. The first launch asks, before
OpenCode's window opens:

```
This project's files name a database on your computer:
  localhost:5432 (PostgreSQL), in .env
The app may need it to run. With a yes the agent can read and change what is in there, whichever project it belongs to. With an administrator's login it can also run programs on your computer. If you don't know the address, or didn't write these files, say no.
Let the agent use it? [y/N]
```

`y` does what `allow localhost:5432` does, which you can type at any time; Enter
alone is a no. Several databases are one question, five at most. You are asked
until you have answered once: Ctrl-C at the question stops the launch, and the
next one asks again. Where nobody can answer (no terminal), the launch prints
the command to type. After a yes a program in the sandbox connects to
`localhost:5432` as it does on your computer, and logs in with the marker that
it finds in your file. You write no policy file and change no address. The
project's next launches remember it. `databases` lists what is open, and `deny
localhost:5432` closes it again and ends the connections there.

- **Nothing opens by itself.** What a file says opens no database, whoever wrote
  the file: that takes your yes, your command, or your policy file. A project that you
  cloned can name any port, so the question says which file names it.
- **What opens** is this one port, for one protocol: PostgreSQL's at 5432, MySQL's
  (MariaDB's too) at 3306, Redis' at 6379, and at another port any of the three.
  Every other port of your computer stays closed, and HTTP on this one. The ports
  by which Docker takes commands (2375, 2376) and the console's never open.
- **Whatever listens there now is what the sandbox reaches.** If another
  project's database has the port today, it is that one, and a program in the
  sandbox can try a password of its own on it. What "An application's Postgres
  connection" says of the rows and of the database user's rights holds here too.
- **A password goes to the port that your file gives it,** or to the database's usual
  port where the file has none and says which database it is. At any other port of
  your computer the login asks you on the console. It asks once too where the file
  leaves the port open, where the sandbox wrote it, where the file has none after
  the sandbox changed a line that sets a port or names a database, and for a
  password that the proxy knows from an earlier version.
- **A server that you installed on your computer can be a way out of the sandbox.**
  PostgreSQL runs programs for a superuser (`COPY … FROM PROGRAM`), MySQL writes
  files for a user with the right `FILE`, and a Redis older than 7 writes its file
  where it is told to. They do that as the user that the server runs as; with
  Homebrew's PostgreSQL that is you, and it asks nobody for a password. A server in
  a container (`docker compose up db`) can do it in its container only. So take
  that one, or give the project a database user without these rights and have the
  server ask for a password.
- **What the launch asks about** are the databases that your files had before a sandbox
  ran in this project for the first time. After that nobody knows who wrote an
  address, so no launch asks about a new one: `allow localhost:5432` opens it all the same, and
  the console says so when the sandbox tries one. `127.0.0.1`, `::1`, `0.0.0.0` and
  `host.docker.internal` are your computer too.
- **The database may start later.** While it is off a program gets "connection
  refused", as on your computer, and about a second after you started it the
  program is through. If it stops while the sandbox runs, the first program that
  comes is still let in, and finds nobody; from then on it is "connection refused"
  again. While it is off a program in the sandbox can have a server of its own on
  that port, and keeps the port as long as it runs.
- **How the connection gets there:** a helper in the sandbox listens on the
  sandbox's `localhost`, the proxy looks at the connection and does the login,
  and the launcher dials the port on your computer. No port is published, and it
  ends with the launcher's window. Docker Desktop runs in a virtual machine, which
  the launcher can't be reached from: there the proxy dials
  `host.docker.internal`.
- **Not opened:** MongoDB and other databases whose login the proxy doesn't do,
  and the name of a service in your compose file (`db`): the sandbox isn't in
  that network. Publish the service's port (`ports: "5432:5432"`) and say
  `localhost` in `.env`.
- **MySQL's socket:** PHP and the `mysql` client take `localhost` for a Unix socket.
  While your database at port 3306 is open, that socket is in the sandbox too
  (`/run/mysqld/mysqld.sock`, `/tmp/mysql.sock`). No other database's is, and
  programs with another path need `127.0.0.1`.

### A database on another server

It opens with the same command, and the first launch names one that a `.env` has:

```
The project's files name a database on another computer: db.dev.example.com:5432 (PostgreSQL). To let the sandbox use it, type: allow db.dev.example.com:5432
```

That opens the one port, for the database's protocol: nothing else of the host, HTTPS
neither. `allow db.dev.example.com`, without a port, is the other way round: it
opens the host's website and not the database.

- **Look at the name before you open it.** The agent can do there what the
  database's user may, and what it reads goes to the model. Open a development or
  test database, never one that holds real customer data.
- **The port** has to be the usual one of a database: 5432, 3306 or 6379. Another
  one opens where the first launch named it, or with a line in your policy file:
  `"databases": ["db.dev.example.com:6543"]`.
- **Never opened, whoever says so:** the proxy's own addresses, those of the
  computer that Docker runs on, link-local ones, the metadata services of clouds,
  and Docker's ports. The proxy judges the address that the name leads to, at each
  connection.
- **`deny db.dev.example.com:5432`** closes it, and it stays closed until you open it
  again. `deny 0`, the answer to a question about a password, is about that password
  only.
- **Redis goes there as the program asks:** with `redis://` the password crosses the
  network in clear, also where your file says `rediss://`, if the server takes
  connections without TLS. One that speaks only TLS doesn't get it so: the proxy
  first sends a `PING` of its own, and the password only after a Redis answered.
- **With the policy file** you can open a server as before, its port in `allow` and
  the host in `uninspected`. That lets every protocol through, uninspected, and
  `uninspected` holds for all ports of the host. `deny HOST:PORT` doesn't close that.

### An application's Postgres connection

An application in the sandbox (its own connection, its migrations, its
integration tests) logs in to PostgreSQL with the marker it finds where
the password was. The proxy does the login with the real password, which
never enters the sandbox, and then passes every byte through unchanged.
You open the server with one command, `allow localhost:5432` or `allow
db.dev.example.com:5432` (above).

- **Rows reach the sandbox in clear.** After the login the proxy reads
  nothing: not the queries, not the results. What the application selects,
  the agent can print, and it then goes to the model's vendor with only
  the values the store already knows masked. Connect a development or test
  database only, never one that holds real customer data.
- **The database user's rights are the only limit** on what the agent
  does there, `DROP TABLE` included. Give the sandbox a user that may do
  no more than the work needs.
- **Where the password goes:** only to the host its file names with it: in
  a URL (`postgres://app:…@db.dev.example.com/app`), in a connection string
  (`Host=db.dev.example.com;Username=app;Password=…`, `Server=` too), or on
  a line of its own beside it (`DB_HOST` and `DB_PASSWORD`, see "Password
  and host side by side" below). Toward any other host the login waits for
  your approval on the console; the client is told so, and connects again
  afterwards. So does a password you move to another host later (see
  "Markers" under Gateway). The sandbox's own password (`postgres`) goes as
  it is.
- **Password and host side by side** in a file of yours are enough for a
  login to a database (Postgres, MySQL, Redis), and for nothing else: a
  request over HTTP to that host still asks.
  - *What counts:* names that differ only in the word for the password and
    the one for the host (`DB_HOST` and `DB_PASSWORD`, `DBHOST` and `DBPASS`,
    `REDIS_HOST` and `REDIS_PWD`); `host` and `password` in one object or
    section (JavaScript and other code, JSON, YAML, TOML, INI), each
    environment's for itself; a database's URL without a password beside the
    password of the same name (`POSTGRES_URL=jdbc:postgresql://db:5432/app`
    and `POSTGRES_PASS`, `spring.datasource.url` and
    `spring.datasource.password`); the user's password where the name has no
    other (`DATABASE_HOST` and `DATABASE_USER_PASSWORD`); an address with its
    scheme (`address: tcp://db:5432`); and in a file of settings one string as
    StackExchange.Redis takes it, with one host and its port
    (`Redis=cache:6379,password=…`).
  - *A password that the file refers to by name* counts as if it stood there:
    `POSTGRES_PASSWORD=…` and
    `DATABASE_URL=postgresql://app:${POSTGRES_PASSWORD}@db/app` in one file,
    with `$NAME` too and with `%(name)s` as Python's settings have it. A
    compose file has its settings in the `.env` beside it.
  - *What still asks:* anything that can mean something else. Two hosts for
    one name, or a name twice with another value; a host that is a variable,
    a template, a list or a call; a password whose host stands in the object
    around it, or in another file (PgBouncer's `userlist.txt` and
    `pgbouncer.ini`); a reference to a setting that has two values, or that
    another file or only your shell sets; names of another service (`SMTP_`,
    `MAIL_`, `LDAP_`, `FTP_`).
  - *An address that the sandbox wrote doesn't count,* wherever it wrote it
    and however much later you put a password beside it: the proxy keeps
    those addresses. Neither does a reference once the sandbox wrote a line
    with it, or the line that sets it, and neither does what git brought for
    the sandbox. That is so for a password in one string with its host too, and
    for a token in an `.npmrc`, a `.netrc`, docker's config or a kubeconfig in
    the project: where the agent wrote `postgres://app:changeme@db/app` and you
    put the password in, the first login asks. Only a plain web address isn't
    kept (`https://host/`, with no `user@`): lockfiles have thousands of them.
  - *A project that you have used with a version before this one* goes on
    asking: its passwords have been in the sandbox, and nobody knows which
    addresses the sandbox wrote. In one string a new password still goes to
    its host, unless the sandbox writes that host from now on.
  - *The price:* if the address in your file is wrong, the password goes
    there unasked.
- **A password with signs has them in escapes in a URL**
  (`postgres://app:Zq7%2FkP2m@…`), and no program sees them: it takes them off.
  So the agent reads the marker there that `.env` has for `Zq7/kP2m`, and a
  database in the sandbox that got one lets in who comes with the other. The
  proxy puts the escapes back where a marker is the password of a URL, in a
  file and in a request, as your files have them. There are none in this login
  and those below, in `git push`, in a header, a field or a body.
  - *A variable that has the escapes itself* (`DB_PASSWORD_ENC=Zq7%2FkP2m`)
    keeps a marker of its own: a program reads another string there. It may go
    where the password may.
  - *A sandbox that you have used with a version before this one* can have a
    database that was set up with the URL's old marker. It doesn't know the new
    one: set its password again, or delete its data.
- **TLS toward the sandbox** is the proxy's, with its CA, as for HTTPS:
  `sslmode=verify-full` works with `sslrootcert=system`, not with a CA
  file of the server's. A client that connects in clear is taken too.
- **TLS toward the server** is used where the server has it. The login is
  SCRAM-SHA-256. A server that wants the password in clear or as an MD5
  hash gets it only over TLS with a certificate that verifies
  (`-upstream-ca-file` for a CA of your own); GSSAPI, SSPI, OAuth and
  client certificates aren't done.
- **The agent's own queries aren't what this is for.** `psql` in the
  sandbox logs in the same way, but for an agent that reads your data an
  MCP server of your own, with the queries you allow, is the better door.

### An application's Redis connection

An application in the sandbox logs in to Redis (or Valkey, which speaks
the same protocol but was not tested) the same way: it sends the marker it
finds where the password was, in `AUTH` or in `HELLO ... AUTH`, and the
proxy puts the real password in its place. Everything else passes through
unchanged. You open the server with one command, `allow localhost:6379` or `allow
cache.dev.example.com:6379` (see "A database on your own computer" and "A database
on another server").

- **What the keys hold reaches the sandbox in clear**, and the Redis
  user's rights are the only limit on what the agent does there, as with
  Postgres. Give the sandbox an ACL user that may do no more than the
  work needs, without `CONFIG` and `ACL`.
- **Where the password goes:** only to the host its URL names
  (`redis://:…@cache.dev.example.com`, `redis://user:…@…`, `rediss://`), or
  to the one beside it (`REDIS_HOST` and `REDIS_PASSWORD`, see "Password and
  host side by side" under Postgres). Toward any other host the login waits
  for your approval on the console; the client is told so in a Redis error,
  and connects again afterwards. The sandbox's own password goes as it is.
- **Without TLS the password goes in clear text.** This differs from
  Postgres: Redis has no login that keeps the password from the wire, and
  internal Redis servers mostly have no TLS. With `redis://` the real
  password crosses the network between the proxy and the server
  readable, toward the host it is bound to or approved for.
- **`rediss://`** is TLS on both sides. Toward the sandbox it is the
  proxy's, with its CA, as for HTTPS: a client that verifies with the
  sandbox's trust store works, one given the server's own CA file fails.
  Toward the server the proxy verifies the certificate
  (`-upstream-ca-file` for a CA of your own) and never falls back to
  clear text; the error names what failed. The proxy doesn't add TLS a
  client didn't ask for: a server that speaks TLS only needs `rediss://`
  in the application. Client certificates aren't done.
- **Only the login at the start of a connection is done.** The proxy
  reads the commands a client sets its connection up with (`AUTH`,
  `HELLO`, `CLIENT`, `SELECT`, `PING`, `ECHO`, `INFO`, `COMMAND`,
  `READONLY`, `READWRITE`) and stops at the first other one. A marker
  anywhere else stays a marker, also in an `AUTH` sent later on the same
  connection.
- **The password doesn't come back on the connection it went in on.** A
  reply there that holds it (`CONFIG GET requirepass` returns it) closes
  the connection before it reaches the sandbox, with an alarm. This stops
  an accident, not an agent that tries: other connections aren't watched,
  so one that may use `ACL` can make a user of its own, log in as that
  user and read `requirepass`. It also catches the password as it is
  only, not a hash of it (`ACL LIST` shows SHA-256 hashes). A user
  without `CONFIG` and `ACL` is what closes this. A plain word found outside
  a secret file and a number of four or five digits are caught as a whole
  reply or between quotes only: ordinary replies hold such a word.

### An application's MySQL connection

An application in the sandbox logs in to MySQL or MariaDB with the marker
it finds where the password was. A MySQL client never sends its password:
the server sends a nonce first, and the client answers with a scramble of
the password and the nonce. So the proxy passes the server's nonce on,
knows the marker by its scramble, and answers the server with the real
password's. Everything after the login passes through unchanged. You open the
server with one command, `allow localhost:3306` or `allow
db.dev.example.com:3306` (see "A database on your own computer" and "A database on
another server").

- **Rows reach the sandbox in clear**, and the database user's rights are
  the only limit on what the agent does there, as with Postgres.
- **Where the password goes:** only to the host its file names next to
  it, in a URL (`mysql://app:…@db.dev.example.com/app`, `mysql+pymysql://`,
  `mariadb://`), the data source name of Go's driver
  (`app:…@tcp(db.dev.example.com:3306)/app`) or a connection string
  (`Server=db.dev.example.com;Uid=app;Pwd=…`, `Password=` too), or beside it
  (`DB_HOST` and `DB_PASSWORD`, see "Password and host side by side" under
  Postgres). Toward any other host the login waits for your approval on the
  console; the client is told so in a MySQL error, and connects again
  afterwards. The server is sent nothing of that login. A password of the
  sandbox's own goes as the client sent it, and the proxy takes no part
  in that login.
- **The methods:** `mysql_native_password` and `caching_sha2_password`,
  also when the server asks to change from one to the other. Any other
  (`sha256_password`, `mysql_clear_password`, `client_ed25519`, `parsec`,
  PAM, Kerberos, LDAP), a second factor and client certificates aren't
  done: the error names the method.
- **What crosses the network is a scramble, not the password**, with or
  without TLS, as from any MySQL client. Whoever reads it, or answers in
  the server's place, can test guesses of the password against it: give
  the database user a long random password.
- **`caching_sha2_password` sometimes wants the password itself:** when
  the server has not cached it, which is after every restart of the
  server, after `FLUSH PRIVILEGES` and after a change of the password.
  The proxy sends it only inside TLS, and never under the server's RSA
  key. The certificate need not verify: a MySQL 8 server makes itself a
  self-signed one by default. So someone who can put himself between the
  proxy and the server on the network can get the password then; the
  proxy's log says for each login whether the certificate verified
  (`tls_verified`; `-upstream-ca-file` for a CA of your own). A server
  without TLS is refused at that point, with the reason; the login works
  again once the server has cached the password.
- **TLS toward the sandbox** is offered when the server offers it, and is
  the proxy's, with its CA, as for HTTPS: a client that verifies with the
  sandbox's trust store works, one given the server's own CA file fails.
  A client that connects in clear is taken too.
- **TLS toward the server** is used whenever the server has it, for a
  login with a marker. For a password of the sandbox's own the proxy
  does what the client did.
- **The port:** on 3306 the proxy knows a MySQL server by its greeting at
  once. On another port a connection takes 300 ms longer to open, because
  the gateway first waits for the client to speak.
- **Only the login at the start of a connection is done.** A client that
  logs in again on a connection it has (`COM_CHANGE_USER`, which some
  pools use to reset a connection) sends the marker's scramble to the
  server, which refuses it.

### Proxied mode

`redactproxy -proxied` starts no sandbox and needs no Docker. Your own agent (Claude
Code, OpenCode, ...) runs on your computer, on your real files, and only its traffic
to the model goes through the proxy.

```
cd my-project
redactproxy -proxied
```

It prints the address, and for Claude Code the line to type in another window:
`ANTHROPIC_BASE_URL=http://127.0.0.1:7100/<token>/v/anthropic claude`. Any other agent
gets the address of its model's maker as its base URL; OpenCode has it as
`provider.<id>.options.baseURL` in its settings. The agent keeps its own key or login.

**It protects less than the sandbox,** and says so at each start: what the agent runs
has your real secrets and the whole network. Only the model doesn't see them.

|  | `default`, `paranoid` | `proxied` |
|---|---|---|
| The model sees | stand-ins | stand-ins |
| The agent's commands see | stand-ins | your real secrets |
| The network of these commands | the policy's hosts | all of it |
| A file the agent changes | goes through the proxy | is changed at once |

- **To the model** goes what the agent sends, after the rules of `default` have
  searched it: prompts, files it read, output of commands, inputs of its tools. The
  start learns the values of the project's files first, as a sandbox's does, so a
  password from `.env` is hidden in a log too. A file's name counts, where the agent's
  tool says it.
- **To the agent** go the real values in the place of each marker and stand-in, in
  texts and above all in the inputs of its tools. What it read from a file it writes
  back as it was, and in a JSON file, or one line of it, a value has the escapes that it
  needs. The input of a tool arrives whole and not in pieces.
- **Where a marker stays one, or a value may be wrong, the console says so.** Look at
  the file then:
  - A marker that the model misspelled stands for nothing. Nobody guesses for what: it
    is left as it is.
  - A value of more than 8 KiB has a short mark in its place, and what it stands for is
    known until the proxy ends. After a restart the agent has to read the file again.
  - A value with a quote, a backslash or several lines goes as it is into a command, or
    into a file other than its own. How it has to be quoted there is in no data.
- **The next request** has the same markers for the same values, so the vendor's
  prompt cache holds. It breaks once when a value becomes known in the middle of a
  session.
- **What the vendor signed** (Anthropic's thinking) stays as it is, both ways. Where
  the agent shows it to you, you see markers in it.
- **Your key** goes as the agent sends it, in its header, to the vendor in the
  address and to no other. Anywhere else it is hidden. Cookies aren't passed on. If the
  vendor redirects to another host, the proxy doesn't follow: neither the key nor the
  request goes there, the agent gets an error, and the console says so.
- **The address is a secret.** Who has it can send a marker and have the model repeat
  it, which gives the value. So it has a random token, listens on this computer's
  loopback alone, and other users and web pages don't know it. It is kept in the
  project's state directory (`proxied/token`) and stays the same, so it can stand in
  an agent's settings.
- **Which mode it is, is asked for at each start.** It isn't remembered, and no file can
  turn it on: a policy with `"mode": "proxied"` is an error. So is `-paranoid` beside it, and a
  flag that is for the sandbox. `-workspace`, `-state-dir`, `-port`, `-declared-file`
  and `-declared-domains` work; the last two are taken from the sandbox's launches of
  this project if you leave them out.
- **On the console** you can type `list`, `show N`, `fp N`, `resume` and `stop`. Once it
  is stopped the agent reaches no model: it doesn't go around the proxy by itself.

It covers Anthropic's messages, OpenAI's chat completions (and what DeepSeek, xAI and
OpenRouter have like them), OpenAI's responses and Google's `generateContent`, as whole
answers and as streams. JSON of another shape is searched and resolved too, string by
string, but a marker that a stream cuts in two stays a marker there. What can't be
searched isn't sent, and the agent and the console are told: a form with a file, a
compressed body other than gzip, a WebSocket.

What it doesn't cover:

- **Pictures and PDFs** go to the model as they are. The console says so for each.
- **What the agent sends elsewhere** isn't seen here: its telemetry, web searches, MCP
  servers.
- **Bedrock, Vertex, Azure and Codex with a ChatGPT login** have no address here.
- **A weak value is hidden where a rule finds it** and not wherever it is quoted, as in
  `default` ("A known value in clear"). A value that you add to a file while it runs is
  known once it passes in a request.
- **A password that is an ordinary word** (`sunshine`) is hidden where a rule finds it
  and where the agent has it from a marker of the model's, after a restart too: the
  proxy tells that place by the characters beside the word. If the agent writes a new
  text around it, the word goes in clear. Hidden everywhere it would change your code.
- **A value that nothing marks as one** goes in clear if it isn't in a file that the
  start learned: `cat ~/.vault-token` prints a bare word, and no name beside it says
  what it is.
- **A word of the API's** (`user`, `tool_use`, the name of a tool or a model) stays where
  the API reads it, even if a password is the same.
- **The model can use a value without seeing it**: a marker that it writes into a
  command or a URL is the real value when the agent runs it. What a page or a file
  tells the model to do can so send a secret away. The sandbox is what prevents that.
- **The model's maker sees** your user name and folders in paths.

### Finding secrets beforehand

```
redactproxy discover -workspace . [-kube-context prod] [-out ~/declared.json]
```

lists the values whose place says they are secrets: `.env` files under all
the names that are known (`.env.local`, `.env-prod`, `.environment`,
`.flaskenv`, `.dev.vars`, `.secrets`, what is in `.envs/`) and
direnv's `.envrc`, `appsettings*.json` and `secrets.json` (passwords in connection strings
too) and, with `-kube-context`, that context's Secrets through `kubectl`.
It prints source, key and length, never the value, and warns about file
names that hold an e-mail address, an IP address or a long number: the
agent sees names as they are. What it can't read or search, a file over 16 MiB
too, it names.

- **`-out`** writes the values as a declared-secrets file, the JSON array
  the proxy's `-declared-file` reads, mode 0600; an existing file is never
  overwritten. It holds the values in clear: keep it out of the workspace.
- **`launch -declared-file ~/declared.json`** passes it to the proxy as a
  file secret, after checking it as the proxy will; the sandbox gets
  neither the file nor its path.
- **`launch` does the workspace part itself**, straight into the store, and
  the Kubernetes part with `-kube-context`. Each value's origin is the
  file it was found in, so the console can name it, and `fp` there takes
  one out for good: a later launch doesn't put it back. A value of four or
  five characters goes in as a password that is matched as a whole word,
  not as a declared value; shorter ones, and the words of the list below
  (`admin`, `postgres`, `changeme`), are left to the detectors. `discover`
  is for a look at what would be found; what `-out` writes is declared by
  hand when you pass it, so take the short values and ordinary words out
  of it unless you want them matched inside other words.

### Shell completion

```
eval "$(redactproxy completion bash)"    # or: completion zsh, after compinit
```

completes the subcommands, their flags and the proxy's own flags.

## The faces

In proxied mode there is no sandbox, and only the LLM vendor's face and the console
are there (`internal/vendor/proxied.go`; "Proxied mode").

- **Filesystem** (`internal/fsproj`). The sandbox sees a projection of the
  workspace, never a bind mount.
  - **Going in:** files and names are redacted. The real `.git`, ignored
    paths (except secret files), archives, SQLite and binaries that hold a
    known value stay out.
    - **One archive goes in: `gradle-wrapper.jar`, as Gradle published it.**
      `./gradlew` doesn't start without it. The proxy compares its SHA-256
      with a list from gradle.org, which `tools/gradle/update.sh` refreshes;
      any other jar stays out, one newer than the list too. The sandbox can
      change the wrapper to another published one (`./gradlew wrapper`); a
      jar that isn't on the list doesn't go back to your disk. The wrapper
      then downloads Gradle itself from services.gradle.org, which has it on
      GitHub: the proxy fetches it from there, and `github.com` needn't be in
      your policy.
    - **A text needn't be in UTF-8.** One in UTF-16 or UTF-32, with a byte
      order mark or without, is read in that, and any other in Windows-1254,
      where old Turkish files have their `ş` and `ğ`. In Latin-1 or
      Windows-1251 some letters are others then, but the names and values the
      rules go by are ASCII. The stand-ins show in the file's own encoding, and
      every byte of the rest is what it was, there and back. A file with lines
      in two encodings stays out if it has a value where the rules can't hide
      it. A PDF, and what has bytes that no text has, is a binary file.
    - **A file the sandbox has already goes out of its sight** when it becomes
      one that stays out, and you are told why.
    - **What can't be read stays out, and nothing else.** That is a directory
      or a file of another user's (`./data/postgres` of a database's
      container), and a file on which the proxy's search for secrets fails. The
      console names it with the reason, once. The other way it is the same: a
      file that the sandbox writes and that can't be searched isn't written to
      your disk. Such a file is tried again when it changes and at the next
      launch, a directory on every pass.
    - **What a file teaches is hidden in the files before it too**, and in
      the directories beside the workspace, before the sandbox starts: a
      password that only `docker-compose.yml` calls one is hidden in
      `README.md` as well. A file that still has a value found after it was
      projected when the files were gone through 16 times stays out; the
      log names it, and the next launch, which knows the value, has it.
    - **An address in a catalogue or a font is covered**, and the file goes
      in. A gettext catalogue (`.mo`) and a font (`.ttf`, `.otf`, `.eot`)
      mostly hold a known value because their translator or designer is named
      in them, and without the file the app has lost a language or its build
      stops. So an e-mail address, a phone number, an IP address or a host
      name of 14 bytes or more is written over there with as many bytes,
      `redacted` and letters of its own; nothing else in the file changes.
      The log names the file. It stays out as before if it holds a known
      password, token or key, an address outside its texts (a font's: its
      table of names) or in another form, if the font is signed, or if the
      catalogue would no longer be in order. A secret that stands in no text
      of the workspace isn't known, and shows in it as in any binary file.
      Pictures, PDFs and programs stay out: they may hold the address a second
      time, packed.
  - **The proxy's own directories never go in:** the state directory of this
    project or of another (`~/.redactproxy`, or where `-state-dir` puts it),
    and the store key's file. They are told by what is in them, so a link, a
    bind mount, another case or a new name makes no difference. `launch`
    refuses a workspace and a `-mount` that holds one. If one turns up while
    the sandbox runs, it leaves the projection with the next pass, git in the
    sandbox refuses every command until it is moved out, and the sandbox can
    neither write into one nor make a directory look like one. The store key
    itself is a known value: a copy of it, in the history too, shows its
    marker.
  - **Dependency and cache directories are skipped, git or not:**
    `node_modules`, `bower_components`, `.npm`, `.pnpm-store`, `.yarn`,
    `.cache`, `.parcel-cache`, `.turbo`, `.next`, `.nuxt`, `.svelte-kit`,
    `.astro`, `.angular`, `.gradle`, `.terraform`, `__pycache__`, `.venv`,
    `venv`, `.tox`, `.nox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, at
    any depth.
    - **Not scanned:** a value in them never enters the dictionary.
      Third-party code is full of key- and IP-shaped strings; taken for
      secrets, they make OpenCode's own copies of them raise alarms on
      every path.
    - **Not projected:** the sandbox doesn't see them. It installs its own
      dependencies (the registry must be in `allow`), and its copies are
      never written back.
    - **Kept:** the sandbox's own `node_modules`, `.pnpm-store`, `.venv` and
      `venv` are there again at the next launch; the other caches aren't.
      One goes when the workspace no longer has the directory around it, or
      git tracks a file in it. `reset` removes them all.
    - **Exception:** a file git tracks is projected wherever it lies.
    - **Build output** (`dist`, `build`, `target`) isn't in the list. Without
      git (next item) it is scanned and projected.
  - **Without git** there is no `.gitignore` to go by: every file outside
    the skipped directories is scanned and projected. Run `git init` and
    list build output in `.gitignore` to keep it out.
  - **Coming back:** a changed file returns by a line merge. Untouched lines
    are copied from the real file byte for byte. A known value in clear in
    a written line becomes its marker, with an alarm. A marker in them
    becomes its value only in a file that holds that value; a credential's
    marker written elsewhere stays a marker. In a JSON document the value
    gets the escapes of the string it is put in, and in the password of a URL
    those of a URL.
  - **What the sandbox adds is yours alone to write:** whatever the umask in
    there, a file it makes or changes gets no write bit for the group or for
    everyone (0644, 0755) that the real file didn't have.
  - **A binary file with a covered address** gets it back in its place, byte
    for byte: the file changed elsewhere, a copy, a program it was built
    into. A text the sandbox read from it gets the address like any other.
    Where that can't be, the file stays in the sandbox and you are told: an
    archive with it (`.zip`, `.tar`), whose checksums would be wrong, a file
    that was cut inside the cover or has a letter of it changed, a copy in a
    directory that doesn't hold the address, and a covered catalogue that was
    compiled anew from its `.po` file, whose stand-in is longer than the
    address. Compile that one outside, and a new one too: where none was, the
    catalogue goes to the real disk with the stand-in in it. What a program
    packed can't be seen: in an archive the address stays covered, as a marker
    in a text file there stays a marker. A piece of a cover is known by its
    first fourteen letters, or by the eight bytes before or behind it. In a
    file cut closer on both sides it stays, and in a text, as a piece of a
    marker does.
  - **Text the store doesn't hold** (a value over 8 KiB, base64 in lines
    over 16 KiB, a value with `__redacted_` in it) shows as a cut,
    `__redacted_cut__<12 hex>__`. A value over 8 KiB is hidden wherever it
    stands all the same: the store keeps keyed sums of its pieces, not its
    text ("A large value" below). Only the real file has the text, so
    nothing the sandbox writes takes it away:
    - **Kept,** moved or doubled in its file, a cut comes back as its text.
      Around it the sandbox changes what it likes.
    - **Dropped,** its text stays in the real file, and the rest of the
      change is taken. Of a file written anew without it, nothing is.
    - **Put where its text would show** (a text that is known only by what
      stands around it, such as a value with `__redacted_` in it, under a name
      that is no secret's): the change isn't taken. To know that, every change
      of a file with a cut scans the file once more.
    - **In a file with over 1000 different ones,** no change is taken.
    - **In a new file,** a copy or one renamed in the sandbox, a cut stays a
      cut. `git mv` renames the real file, text and all.
    - **Not taken** means: a notice on the console once the file was left
      alone for three seconds, the sandbox's version in `state/conflicts`,
      and the real file again in the sandbox.
  - **Bytes in the wrong encoding take no value away.** A marker or a stand-in
    is ASCII, so it becomes its value between any bytes: an editor saved the
    file in another encoding, or put one letter of it in. A tool that reads
    UTF-8 and writes `\ufffd` for each letter it can't read doesn't spoil the
    lines it left alone. Where a value can't be put back, a marker in UTF-16 in
    a file of ASCII, say, the change isn't taken, and the sandbox's version is
    in `state/conflicts`.
  - **Deletes and conflicts:** deletes go to `state/trash`, with a notice for
    a file with a cut. On a conflict the real side wins, and the sandbox's
    version goes to `state/conflicts`.
  - **A file that becomes a directory of its name,** or a directory a file, does
    so on the other side too. What the sandbox has where you made one goes to
    `state/conflicts`. A directory of yours with a file in it that the sandbox
    doesn't see (an ignored one) stays, and you are told.
  - **A Mac's disk and a Windows drive take `Readme.md` and `README.md` for one
    name**, the sandbox's doesn't. What stays out, is skipped or can't be written
    because of its name, is so by each name that your disk takes for it. If you or
    the sandbox change a name in case only, the other side gets it as it was
    changed, though git goes on listing the old one until the new one is
    committed. Where the sandbox makes `README.md` beside `Readme.md`, you keep
    the one that you have and are told; the other is written when the first is
    gone. What it puts in `src` beside your `Src` goes into `Src`. The sandbox's
    git can go over to a branch that has such a name in another case. A merge, a
    pull or a rebase that brings one ends there in a Mac's folder, and says so:
    run that one on the host.
  - **`é` can be one letter, or an `e` with an accent behind it.** A Mac's disk
    takes both for one name, and programs there write the second where git has the
    first. The sandbox has such a file once, by the name in the repository. The
    proxy's git, which is Linux's, takes the second for a new file as well:
    `git add -A` in the sandbox commits it twice, and `git clean` deletes it.
  - **What fails deletes nothing.** The disk is full, a directory is read-only,
    a name is none on your file system (`a:b.txt` on a Windows drive), too many
    files are open: the sandbox keeps what it wrote, you keep what you have, and
    the other files go on. Each pass tries again; you are told once, with the
    reason. Only a file of yours with a value in it that has to be hidden from
    now on, and can't be, goes out of the sandbox's sight until it can. The
    next launch tries again as well ("Stopping, and starting over").
  - **A session's last pass comes after the sandbox has stopped**, and takes
    what it wrote just before that. If it can't get through (git can't read the
    index, Docker kills the proxy after ten seconds), or the proxy ended by
    itself (a crash, no memory left) and the sandbox wrote on until the launcher
    had it stopped, the next launch sets aside in `state/conflicts` whatever
    differs from your project. If there is no last pass, because the machine goes
    off, the last second or so of the sandbox's work can be gone.
  - **Git:** the sandbox has a `.git` without a commit. Its git commands run in the proxy
    on the real repository, their output redacted, the projection in step
    before and after ([git.md](git.md)). Its remotes are the ones of the
    start, reached by the proxy; a push that adds a secret waits for approval.
- **Vendor face** (`internal/vendor`). OpenCode's providers point at it. The
  key's marker, in the auth header only, becomes the real key, toward that
  vendor only. A Claude subscription token reaches the messages endpoints
  only. A known value in clear anywhere else in the request goes as its
  marker, with an alarm. The exception, toward Anthropic: a thinking
  block or encrypted content the face passed on from Anthropic goes back
  as it came, since masking breaks its signature; the same block written
  or changed in the sandbox, or by the model inside a tool's input, is
  masked. Toward every vendor the face asks for gzip, an encoding it can
  read, whatever the client accepts; a gzip answer goes decoded to a client
  that doesn't accept gzip, and a gzip stream to every client. What it
  relayed from Anthropic is written to the store at the end of each answer.
  Responses pass through untouched, but for an error answer, a stream or
  not, and an error event in a stream (an `event: error` line, or data
  that is a JSON object with an `error` key): a known value in it, the key
  or a piece of it included, goes back as its marker; one that can't be
  scanned (too large, an unknown encoding) is replaced, a stream event too
  large to scan cuts the stream, and a stream in an encoding the face
  can't read is refused.
  - **Debugging:** `-debug-vendor` on the proxy logs what each request is
    made of: path, the names of query parameters, headers and body keys,
    the model, and whether the key is a bound marker, and the start of an
    error answer's body, masked. No secret value. Without it, an error
    answer is logged as its status, length and count of masked values. The
    launcher doesn't set it.
- **UI face** (`internal/uiface`).
  - **Downstream (to the TUI):** markers become values for display, even
    split across streamed deltas. Inside a URL whose host isn't bound to
    the value, a marker stays a marker: a click would send the value
    there. Toward the host it is bound to (the password in your `.env`'s
    `DATABASE_URL`) it is shown as the value. In streamed text a URL with
    a marker is held back until it ends, so its host is known; one that
    goes on for more than 4 KiB keeps its markers. `tui.*` events are
    dropped.
  - **Upstream (to the sandbox):** what the TUI sends back goes through the
    echo table; what you type is redacted. A key you give `/connect` becomes
    a marker bound to its vendor.
  - **Refused:** WebSockets (the TUI's terminal pane), pairing, OAuth
    logins, external logins but Claude Agent's, and binary attachments. Every route and event of the pinned
    server is classified, and an unknown one is refused.
- **Gateway** (`internal/gateway`, `internal/egress`, `internal/sinkhole`).
  - **Markers:** a marker resolves only where its value is bound. A
    credential that came with its destination (URL userinfo, kubeconfig,
    `.netrc`, `.npmrc`, docker config) is bound to it; a database's password
    that stands beside its server's address is bound to it for a login alone
    (see "Password and host side by side" under Postgres); anything else waits
    for your approval on the console. In the workspace, which the sandbox
    can write, only a value the sandbox was never given is bound: at the
    first launch, or when you add a new one, and never to a host that the
    sandbox wrote. A known value next to another
    host binds nothing, whoever wrote the line; a file you mount always
    binds.
  - **Values in clear:** a known value in clear in a request goes as its
    marker, with an alarm, and the marker then follows the rule above. A
    DNS name or a destination in clear can't be rewritten: refused, with
    an alarm.
  - **Responses:** they are redacted after decoding.
  - **Never dialed:** loopback, link-local (the metadata endpoint), the
    proxy's own addresses and its default gateway (the Docker host). A
    database on the user's computer that is open is reached through the
    launcher, or by Docker Desktop's name for that computer
    (`internal/database`).
  - **A database that is open** (`internal/database`, `internal/gateway`): at its
    port the first bytes have to be that database's protocol, or in TLS a Redis
    command. The connection goes to one of the three below and nowhere else.
  - **Postgres** (`internal/postgres`): toward such a one, or a host in
    `uninspected`, the proxy does the login for the client, then tunnels. A
    marker as the password resolves only toward the host it is bound to or
    approved for; a known value in clear is refused, with an alarm.
  - **Redis** (`internal/redis`): there the proxy puts the password in the
    client's `AUTH` or `HELLO` under the same rule, in clear text too, then
    tunnels; `rediss://` arrives through the TLS inspector and goes on over
    verified TLS. The password in a reply closes the connection, with an alarm.
  - **MySQL** (`internal/mysql`): a MySQL or MariaDB server speaks first. A
    connection whose server begins with such a greeting has its login done by
    the proxy: it tells a marker by the scramble the client answers with, and
    under the same rule answers the server with the real value's, then
    tunnels. The password itself goes to the server only inside TLS. Any other
    server's first bytes pass as raw TCP from a host in `uninspected`, and end
    the connection to an open database.
- **Alarms** (`internal/alarm`). Alarms and notices go to the console only.
  **The session never freezes on its own**; you stop it with Ctrl-C if
  something looks wrong.

## A known value in clear

The sandbox holds markers only, so a value from the dictionary in clear in
what it writes or sends is the model's guess (low-entropy values like
hostnames can be guessed from context) or a leak. The proxy can't tell
them apart. On every way out of the sandbox, to the model, to a service, to
DNS and in a push, it **redacts** the value, turning it into its
marker, raises an alarm on the console (one line per value, place and
reason, counted after that),
and the session goes on. Your own disk is no way out: see the next part.

### What the agent types is in your file as typed

An agent writes a test with the route `/api/v1/auth/email/login`. A line in
your notes had made a password of that route. The sandbox showed the file as
written and its test passed, and your file had `__redacted_password_…__` in
it three times, which the agent then committed. A marker in your own file
protects little: you have the value, and the agent has it too, since it
typed it. So in `default` mode:

- **What somebody can write without having read it here is in your file as
  it was typed**, whole or as a piece of a line: an address, a host, a mail
  address, a route, a word or a phrase, a password like `Tiger2024`, a phone
  number, the head that every token of a kind begins with
  (`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`), a test's card number. So it is in
  a binary file, and in the name of a file or a folder that the agent makes.
  The console says so once for a value, in a notice:
  `the sandbox wrote text that is the same as a known value … your file has
  it as it was typed: nothing was changed or held back`. Nothing is broken,
  and nothing is to do.
- **What nobody can guess is its marker there, with an alarm**, as before:
  an issuer's token, a line of a key, a password's hash, a signed token, a
  key in hex, a random password of 16 characters and more. There it is a
  leak. A new file with such a value in its name stays in the sandbox, and a
  binary file with one is not written. So it is with whatever you declared
  (`-declared-file`), however plain, and with every value in `paranoid`
  mode.

**What stands in clear on your disk now that didn't before:** a secret of
yours that is no random value, in a file where the agent wrote it. For that
the agent must have it already: by a guess, or because it leaked. If it is
`DB_PASSWORD=Tiger2024` from your `.env` and the agent writes it into the
README, your README has the password, and the console's notice is all that
tells you. Before, the README had a marker, and an alarm said so. A push from
the sandbox still asks you first (below); one from your own terminal doesn't.
Random values under 16 characters (`d2LkV78zLx!t`), a card's real number and
an IBAN are on this side of the line too: no measure tells them from a
test's.

**The line** is drawn by the text that was typed, and by its type, which the
marker names too: the agent has both, so the answer tells it nothing. An
address, a host, a mail address and a phone number are always typed. In any
other value a piece counts as random if it is 16 characters or more of one
run, has many different characters, and doesn't read as words, a path or a
name (the measure of "A name under a token's key" below); so does a key in
hex of 32 digits, with dashes or without, and a word of 24 characters and
more with signs in it (a framework's secret key, a hash with its salt). Text
in base64 or behind percent signs is read as the text that it is. Of the
38,931 places that the rules hide outside of tests in 220 real projects,
2,228 have a value that counts as random. Known to fall on the wrong side:
an example's key that everybody knows (`0123456789abcdef0123456789abcdef`) is
a marker.

**The agent can't find out more than before** whether what it typed is a
secret. It reads its own text back in both cases, until the file is read
anew (the dictionary grew, you saved the file, the next start): then it sees
the marker, in both cases, as before. `git diff`, `git status` and `git log`
show the marker in both cases, as before. A file with a random value in its
name is missing in `git status`, and one with a plain value is there under
the marker: that tells which side the value is on, which the agent can work
out from the text.

**Your file doesn't hold the value because the agent typed it.** A marker
that the agent writes into the same file stays a marker (a list of ten
thousand passwords, and below it the marker of yours), and a host that the
agent wrote beside the value is bound to nothing, at the next start neither.
From the next start on the file is yours like any other: the value is hidden
in it where it is known from elsewhere, an edit of other lines leaves that
line as it is, and a marker that the agent writes there then becomes the
value, as in every file that has it.

**`fp N` repairs your files.** When you say that a value is no secret, every
file of yours that has its marker gets the value in its place, in both modes:
at once, and later when such a file comes from another branch. Before, the
marker stayed for good. Each start names the files that have a marker of a
value which still is one, ten values at most, with `show N` and `fp N` as
ever: the agent sees such a file as it wrote it, so nobody else tells you. A
value that was written in another form (in base64, with a URL's escapes)
comes back in its plain form.

| What the sandbox writes to your side | Before | Now, in `default` mode |
|---|---|---|
| A line of a file, a known value in it | its marker in your file, with an alarm (a notice for an address or a host); the value itself if the file holds it, or the project, for an address, a host and a mail address, though the console said "marker" | as typed, with one notice, if it can be typed without having been read; else as before. The console says what your file has |
| A binary file with a known value in it | not written, alarm | written if every such value can be typed so; else as before |
| The name of a new file or folder | the file stays in the sandbox (but for an address, a host or a mail address that the project holds) | the file arrives under the name that was typed; with a random value in it, as before |
| A link | stays in the sandbox | the same |
| A commit's message, the name of a branch or a tag, a stash's or a merge's message | as typed, whatever the value, with no word on the console; a marker there stays a marker | the same |
| What the agent shows in OpenCode's window or in an editor (ACP) | as it is, with an alarm | the same |


**A large value**, over 8 KiB, has no marker. The store keeps sums of its
pieces, 32 characters each, made with a key of the store's, and by them its
text is hidden wherever it stands: a cut in what the sandbox reads and
sends, with the same alarms. Written to a file in clear, it stays there as
it is, with an alarm: as a cut it would be lost. These parts of it are not
known: one that reads as text (a word list under a secret's name), less than
32 characters alone (up to 63, depending on where they stand), and lines
wrapped anew at less than 63. Base64 in lines over 16 KiB that no rule took
for a secret, an image in a mail, is hidden where the same lines stand, a
diff say, and is no known value otherwise.

**Which values are in the dictionary.** A value a detector found once is
matched from then on wherever it occurs, with eight exceptions that keep
your own text from turning into markers:

- **A plain word after a password-like name is hidden there only.** A
  name is weak evidence: `// First pass: assign addresses` and
  `unexpected PWD: want %s` read as passwords too, and matched everywhere
  `assign` and `want` turned Go source into markers (in 500 of Go's own
  test files, 63 hits per 1000 lines; now 2.7). So a password found by its
  key's name alone (`password: sunshine`, `"password": "sunshine"`,
  `<password>sunshine</password>`, a `name:`/`value:` pair) that is
  letters only and reads as words is hidden where it stands and matched
  nowhere else. **So a real password that is letters only, in a file that
  is no secret file, is in clear everywhere outside that place**, with no
  alarm. Where it stands it works as before: the marker is put back on
  the way out, and a connection string binds it to its host. These are
  matched everywhere as before:
  - a password with a digit or a sign in it (`hunter2`, `kedi12`,
    `correct-horse`), with six consonants in a row (a letter outside
    ASCII is none, so `пароль` is a word), or of eight letters and more
    that does not read as text by the measure of "A name under a token's
    key" below (`kodylovesyou`, an app's password of 16 random letters:
    two of 1000 such read as a word). Not where the text only speaks
    of something: before a colon (`password: pbkdf2: option 'variant' must
    be …`) and in Markdown's quotes for code (``Pass: `aria-pressed`
    buttons``) a value is matched everywhere only if it looks random. So a
    password that a README gives as ``Password: `hunter2` `` is hidden
    there and in clear elsewhere;
  - a word from a secret file (`.env`, `.npmrc`, `*.tfvars`, PgBouncer's
    `userlist.txt` or the file its settings name as `auth_file`, a mounted
    credential file, the environment), also when another file had it
    first, and after a restart; but see "A password that is a word doesn't
    break your code" below;
  - a word that is the password of a URL, or that another rule finds by
    its place (`.netrc`; `requirepass sunshine` in a configuration or a
    command, not `the requirepass option` in a sentence), or that a JSON
    document marks as sensitive (a Terraform output, a vault's secret);
  - a token or a key that looks random (one that reads as a name: see
    "A name under a token's key" below);
  - what you declared.

  Text is treated the same way where the place says that it is one, and
  nothing but a key's name speaks for a secret. Language files have a page
  of it under such names (`'password' => 'mot de passe'`, `"New password":
  "Nuwe wagwoord"`, `"API key": "API-kulcs"`), and one of them made a marker
  of the words for a password in every file. That is:
  - in a language file one word or more, with numbers, slots (`{{min}}`) and
    the signs of a sentence between them. Its path says what it is: a
    directory (`lang/`, `locales/`, `i18n/`, `translations/`, `values-de/`),
    a language with its country in the name (`messages_pt_BR.properties`), or
    the format (`.po`, `.xlf`, `.resx`, `.arb`, `.strings`, `.ftl`). `ca.json`
    and `config/app.yml` are none. Git's output is read without the files in
    it as well; what was read as text before is text there too;
  - in a table's cell with a verdict, the word that starts the reason
    (`| Pass: contracts/api.md covers it |`), where two more such cells are
    close to it. A line `DB_PASS: …` or `pass: …` below the table is none;
  - anywhere, a word in a URL to no machine: before `host`, or a host that
    ends in `.example` or `.invalid` (`http://alice:port@host/path`).

  Two words under `password:` in a configuration, in code or in a README are
  a password, and so are `abcd1234`, `test-key` and `pass: "circle-check"`:
  matched everywhere, though the same may be text or a part of a name
  somewhere else (`shared-secret-token.ts`). A test that compares one with its
  copy then has the marker on both sides. **What it costs:**
  a password made of words that stands only in a language file
  (`demo_password: "two words"` in `config/locales/en.yml`), or only in such a
  cell of a table, is in clear outside that place.

  With `"mode": "paranoid"` in the policy there is no such exception:
  every such word is matched everywhere, and your code pays for it.
- **Paranoid mode** (`redactproxy -paranoid`, or `"mode": "paranoid"` in the
  policy) also hides what the
  rules otherwise leave visible because it is probably no secret. The search
  of the workspace at the start and the copies of mounted files follow it.
  Hidden there, and visible in every other mode:
  - under a secret's name: a value whose name says that it is a setting
    (`TOKEN_LIMIT`, `PASSWORD_HINT`), a name of the project, a file's name, the
    words of the name itself with others in code (`mcpApiKey: 'mcp-server-api'`), how
    somebody logs in there (`SERVICE_AUTH = 'microsoftOAuth2Api'`), words
    that say "credential" there or that a type makes names of
    (`credential: 'key-round'` in a `Record<ResourceType, IconName>`), words
    in letters that aren't Latin under a key's name (`signing_key: 签名密钥`), a
    list of words, a value that says it was removed (`[hidden]`), a version, an
    algorithm's name, a phrase from a language file or a form, a number in
    the code (`ER_NO_PWD: 45057`, `x = 4111…`);
  - an address of four numbers where a version stands, if no word next to
    it says that it is one;
  - the names in a file of logins, a login with everybody's password in
    `Authorization: Basic`, the message of `${VAR:?message}`, the host and the
    account in a signed Azure URL, the lines of a certificate that say who
    issued it, a seed phrase whose checksum is wrong;
  - in secret files (`.env` and the like) and in settings files (YAML, JSON,
    TOML, ini, properties, a Dockerfile), under a secret's name, whatever
    value stands there: `DB_PASSWORD=secret`, `=function`, `=abc`, `=30d`,
    `=11111111`, `=$Hunter2!x`, `BILLING_PASSWORD=billing`,
    `api_key: sunshine9`. A word, a number or a short value is hidden only
    there: your code keeps its `function`, and other files their `4821`;
  - in the same files, a parameter of a URL with a secret's name (`?pw=…`),
    what stands behind `/hooks/` if it has a digit, and a word in a comment
    that looks like a password (`# old password Hunter2!x`);
  - in the same files, under a name that says nothing (`MASTER`, `NOTE`),
    only what has a password's shape: letters, digits and a sign like `!`
    or `$` together (`Hunter2!x`; outside of secret files it needs a capital
    and eight characters too). In secret files also a capital, small letters
    and a digit in one piece (`Hunter2`), and four or more words in small
    letters joined by `-`, `_` or `.` (`correct-horse-battery-staple`). Under
    a setting's name with a secret's word (`SECRET_NAME`, `PASSWORD_MODE`)
    letters with a digit are enough;
  - a translation catalogue with an address in it, and a file that nobody
    can read from a host other than a package registry: these don't come in.

  The table with an example of each is `guessRows` in
  `internal/detect/paranoid_test.go`. It costs settings, texts and versions
  that show as markers. What stays visible in paranoid mode too: what is no
  value (an empty one, `null`, `${DB_PASSWORD}`, `$PW`, `%s`, `{{ .Values.x }}`,
  `<your password>`, `***`, `password: getPassword()`, `ENC[…]`), a switch
  (`REQUIRE_PASSWORD=true`), and under a name that says nothing every other
  value: `PORT=3000`, `NODE_ENV=production`, `APP_NAME=shop`, and so a password
  like `NOTE=sunshine` or `NOTE=sunshine9`, or a passphrase of three words or
  with blanks. In a JSON file that is no secret file values under names that
  say nothing stay, and words under `token`. Outside of secret and settings
  files the older rules below hold in this mode too (`password: "secret"` in
  code). A value that this mode found and that
  the default mode doesn't take for a secret is visible again when you go
  back.

  Your code stays code in this mode too. Visible is what is certainly a name
  or a version:
  - a package and its version in a manifest, a lock file or a list of
    requirements (`"next-auth": "5.0.0-beta.25"`, `jsonwebtoken = "10"`,
    `JAVA_VERSION=17.0.21.1-ms`), but no address of a private network there;
  - a migration behind its app (`("auth", "0011_update_proxy_permissions")`),
    and a list of names with a secret's word in it
    (`select('username', 'password', 'email')`);
  - a list of words, one a line (a language's keywords): a word in it that is
    known as a value is hidden alone;
  - a setting whose value says where something is or how long, under a name
    that is no secret's: `TZ=Europe/Amsterdam`, `6.hours`, `file:./data.db`,
    `http://localhost:3000`, and a cookie's `SAMESITE=Strict`;
  - a function that is called with what the name says
    (`hashed_password = COALESCE(:hashed_password, …)`), and what answers at a
    route (`"/users/:id/:secret" => "web_requests#show"`).

  And a value that is found as a secret in one place, and that the project
  has as a name when the session starts, is hidden only where a rule finds
  it. A word is a name in the code, also as a part of a longer one
  (`policies` in `default_policies`). A word joined with signs or digits
  (`base64url`, `change-email`) is one where it is called, imported, needed
  as a package, an object's key, an address's host or a file's name. **So a
  password `sommer-wind` is in clear elsewhere if a package is called so.**
  `Tiger2024`, and what looks random, is hidden everywhere. In a JSON file that
  is no secret file, a name without a digit under a token's key
  (`"token": "large-request"`) is hidden there and nowhere else.
- **A name in your code is hidden only where it was found.** A comment
  that says `time.Local`, or a docblock with `password: string|null`,
  makes a host's name and a password of what the code next to it is made
  of. So a value that nothing but a guess speaks for (its key's name, the
  shape of a host's name), that reads as text (see "A name under a token's
  key" below) and that also stands in the code of a source file when the
  session starts is a name: it is hidden where the guess found it, matched
  nowhere else, and shown in git's output and in other text that is no
  file, as the code shows it. **So a real password that is also a name in
  your code is in clear outside that place**, with no alarm. This is
  settled before the sandbox starts: it can't make a password a name by
  writing its marker into the code. In `paranoid` mode this holds for words
  only, as below.
- **A password that is a word doesn't break your code**, in every mode, also
  when it comes from `.env`, a URL or a command. With `DB_PASSWORD=class` or
  `DB_PASSWORD=tiger` the value is hidden where a rule finds it as a secret:
  in `.env`, in `password: tiger`, in `{password: "tiger"}`. It is matched
  nowhere else, so the code, its strings and comments, file names, git's
  output and requests stay as they are, if the word is
  - one that a language has for itself (`class`, `import`, `return`; the list
    is `keywords` in `internal/detect/words.go`), or
  - a name of letters, `_` and dots that reads as words and that stands in the
    code of a source file when the session starts.

  In a string it isn't hidden either: `typeof x === "function"` and
  `getAttribute("class")` are code too, and a marker in a string beside the word
  in clear would tell which word is the password. **What it costs:** such a
  password is in clear wherever no rule takes it for one, with no alarm.
  Declare it (`-declared-file`) to have it matched everywhere all the same.
  A value with a digit or a sign in it (`Tiger2024`) or a random one is hidden in
  the code as well. What stays open:
  - a name that is new after the session started shows as a marker to the
    sandbox. What the sandbox writes as a name in the code of a source file
    reaches your disk as the word; in a string or a comment, as the marker;
  - a password whose marker a sandbox of an earlier session had, before the
    code used the word, stays hidden in the code: that sandbox may have put it
    there. A new state directory settles it.
- **Ordinary words are not matched.** A word that code, configuration and
  documentation are full of and that is also a typical example or default
  password (`password`, `secret`, `test`, `root`, `admin`, `user`, `guest`,
  `default`, `example`, `changeme`, `postgres`, `mysql`, `redis`, `123456`,
  a character repeated; the list is in `internal/detect/words.go`,
  whatever the case) is hidden where a rule finds it as a password, such
  as the password of a URL, and nowhere else. **So a real password that is
  one of these words is in clear everywhere outside that place**: in other
  files, in what the sandbox writes and sends, toward the model, and no
  alarm is raised. The application's login still works: the URL in `.env`
  holds the marker, bound to the URL's host. The sandbox can also log in
  with the word in clear, as with any password of its own. Declare the
  word (`-declared-file`) if you want it matched everywhere all the same.
- **Four and five characters are matched as a whole word only**: where the
  neighbours are not letters, digits or `_`. As plain bytes such a value
  is in hashes, base64 and minified code. Its hex and base64 forms are
  matched as they are. A short password that is an ordinary word on no
  list (`blue`, `main`) is still matched wherever that word stands alone;
  exempt it on the console (`fp`) if that gets in the way, also when it
  came from `.env`.
- **A piece of the alphabet is matched as a whole word only**, however long:
  `0123456789`, an example's password, is a part of every alphabet
  (`…XYZ0123456789`) that a program draws from.
- **A number of four or five digits is not matched** outside the place it
  was found in: it is a port, a year, a size. Under four characters
  nothing is matched.
- **An address is not matched as a piece of an open one**: `128.0.0.0` in
  `128.0.0.0/1`, or `24.0.0.2` in the multicast address `224.0.0.2`. So it is
  in your project's files and in what the sandbox sends. In git's output, in an
  answer from outside and in a file's name the address is hidden there too: the
  sandbox could have the rest put next to it (`git log --format=2%s`). Where it
  wrote the digit or the size next to a marker itself, the address is hidden
  everywhere from then on.
- **In a drawing an IP address is a few numbers.** The path of an SVG icon
  can write its numbers with nothing but their points between them
  (`c0 .275.225.5.5.5h30`), and four of these may have the digits of an
  address in another file. In your project's files such a drawing stays as
  it is: a `d="M…"`, or the `points="…"` of a `<polygon>` or a
  `<polyline>`, whole and on one line, with nothing in it but numbers and
  the letters of a path, be it in an SVG, a page, JSX or a string that holds
  one of these. The sandbox may write and send it, with no alarm. In git's
  output and in an answer from outside an address is hidden there too: the
  sandbox could have it put between the quotes
  (`git log --format='d="M%an"'`). One that you declared is hidden in a
  file's drawing as well. But for this and an open address, an address is
  matched whatever stands next to it, in a longer number too: `tcpdump`
  writes a port behind a dot (`10.0.0.5.443`).
- **What only an earlier version found stays known if this one would hide it.**
  The store says which rules wrote it. After an update today's rules are asked
  about each value that only earlier ones found: would they hide it everywhere,
  if it stood under a password's name in a file of settings? (In a secret file,
  if it stood in one. A key, an address or a card's number is asked by its form,
  and a piece of a value goes with that value.) What they would not hide is in
  clear again from the first start on, with no reset: a number of up to five
  digits, a plain word, a placeholder, and once, in the first update from a
  version whose store doesn't name its rules, a name that your code has. What
  they find in your files at that start, or later in an answer or in git's
  output, is a known value as ever. Every marker and stand-in from before goes on
  standing for its value: in files, in git, and in a session that is older than
  the update. A word that the sandbox put where no rule finds it stays hidden at
  that place, too.
  **The rest stays hidden though no rule finds it**: a password whose line is
  gone. You may have deleted the file; the sandbox may have deleted the line, to
  read the password in your README after the next update. It can be a mistake of
  the earlier version too, and only you can tell. So each start names the ten
  such values that hide the most, with one place of each, and `fp N` drops one.
  **What is open**: a password that is a plain word, outside of a secret file,
  and whose line is gone (`password: sunshine`) is in clear after an update
  wherever it stands without that name. Declare it if it has to stay hidden.

A secret of 24 bytes or more is matched in pieces of 16 bytes too, so what
is left of one that was cut (a log, `head -c`) is hidden as well. A piece
that reads as text is left out: `https://github.` in an address with a
token, `GetCallerIdentity` and `AWS4-HMAC-SHA256` in a signed one, the
`ENC[AES256_GCM,data:` that all of sops' values begin with, the alphabet in
an example's key, words of a sentence in any script. Every
file with the same words lost them. **So a cut-off part of a password made
of words (`correct-horse-ba`) is in clear where it stands without the
rest**; the whole password is matched as before.

A value from `-declared-file` is matched wherever its bytes occur, however
short and whatever word it is.

**A marker put somewhere else hides its value there too.** The sandbox can
write the marker of a value that is hidden in its place only where no rule
finds the value: on another line, under another key, in code without its
quotes, or by a new name of the file (`config.yml` becomes `config.go`). The
next projection would show the value there. So before the proxy writes a file,
it looks at what the sandbox would see of it. A word that would be readable is
hidden from then on, in later sessions too:

- **At that place, in whatever file it is.** The store knows it by sums of the
  letters next to the word. So the word stays hidden there when you rename or
  copy the file or take it apart, when git moves the line, and when the line
  changes on one side of the word.
- **In the rest of the file that holds it,** but for what the sandbox reads there
  in clear already. A new line of yours with the word shows a marker there, and so
  does one that you rewrite on both sides of the word. This doesn't end when the
  sandbox takes its line out again, as git can bring it back. `fp N` ends it.
- **In what git prints of both.**

Any other value is matched everywhere, so also where the sandbox put it. The store
remembers that it did, for the day when the line that gave the value away is gone.

Every other file stays as it is, and so do the names of files and directories.
With `MYSQL_PASSWORD: admin` in `compose.yml` and its marker in a health check
there, `from django.contrib import admin` is what it was. The console says where
the word is hidden now, in a notice.

**Hidden everywhere from then on is what no place can tell:** a word in a file
that git reads itself (`.gitattributes`, `.gitmodules`, `.mailmap`,
`.git-blame-ignore-revs`), since that comes out of git as a name or in an error,
and one that the sandbox puts in many thousand places. An address put into a
drawing or under a key that says version is hidden at every such place, also
where your own file has the same four numbers as a version. `fp N` ends all of
these too.

What you write is yours: a line that you take to another file and rewrite on
both sides of the word is in clear there, as if you had written the word anew.

**Only this project's store knows all that.** It holds in later sessions and after
`redactproxy reset`, for this folder on this computer. Another clone, a second work
tree, the project under another path and a colleague's computer begin with an empty
store. There a value that the sandbox moved is in clear if no rule finds it in some
other place, and a plain word also if one does. So are, after a reset, a password
that the agent moved before the version that remembers it, and a copy of your own
that was hidden only because of a line that the agent took out. An empty store
also takes every address of a server for yours. A value that has to
stay hidden everywhere belongs where the rules find it (`.env`) or into your
declared ones.

Where a value can't be hidden, the marker stays in your file, with a notice: for a
value of one to three characters, which is matched nowhere, and for a number
of a JSON document, where no marker can stand. A change around such a value
that would show it is not taken, and the sandbox gets your file again.

**Git moves lines without a marker.** The sandbox takes the line of a password
out of `config.yml`, renames the file to `config.go` and has git put the line
back, by a revert or a merge. So a value that was hidden in a line stays hidden
wherever git puts that line: in your files, and in the commits that git makes
on the way. If it would show there, it is hidden at that place from then on, as
above. In a line that no version of a file has (`$Id$`, or how a conflict was
solved before, `rerere`) every known value is looked for, a plain word too. If one
of the versions can't be read, for it is over 16 MiB or two minutes are up, all of
such a line is hidden. The projection waits until git has ended. Your own git
changes your files as you do: what it brings is read like any other text.

Two things stay open. A version of a file that a service put together, with a
button that merges a branch, comes whole, and if this session hasn't seen the
line of the password anywhere, it is taken for your file. And git can give a
file with a value of one to three characters a name under which no rule finds
it (`redis.conf` becomes `redis.go`).

**What stands around a value counts only in your files.** There you wrote it.
In git's output the sandbox chooses it (`git log --format='version: %s'`), and
in an answer from outside, a file's name or a text that you quote to it, it
can have chosen it. So a known address is hidden there under a key that says
version too, in a drawing and next to an open address, and so is a password
like `1.2.3`; a package's version that is the same shows as the stand-in. What
a command in a cluster prints (`kubectl exec`, `cp`, `logs`) can be the
sandbox's from the first byte to the last: there a version of four numbers
(`8.1.4.1`) shows as an address's stand-in even if nobody has that address.

**A service that got a value by its marker can answer with it**, at once or
later: an echo, a note it keeps. So what a host got in a request is matched in
all that it answers from then on, in later sessions too, also a plain word or a
number that is matched nowhere otherwise. In other hosts' answers and in your
files nothing changes: with `billing` as the password that one API got,
GitHub's answers still say `billing`, and that API's do again once you type
`fp N`. Left out are the words of the list above and values of one to three
characters: an echo shows them. The proxy doesn't know that two names lead to
one service either: asked under another name, that shows the word. A known
number in a JSON answer becomes a text (`{"pin": "__redacted_…__"}`), as no
marker is a number.

An IP address or a host name has few forms, so the sandbox may hold the
same one by chance. For these the handling is the same on the ways out, but
the console gets a **notice**, not an alarm (`alarm.InClear`). The exceptions
are the DNS name and the destination address in clear: they still alarm.

| Path | What happens |
|---|---|
| Vendor face (requests to the LLM) | the value goes as its marker; the request is sent |
| UI face (what the TUI shows) | shown as it is, since you may see real values; what you send back is redacted, but for a word or a number that is hidden only in its place: quote it, and the sandbox reads it |
| Gateway (other HTTP from the sandbox) | the value becomes its marker, which then resolves only where it is bound; elsewhere the request waits for your approval |
| Gateway, binary body or header name | can't be rewritten: refused |
| Gateway, destination address in clear | can't be rewritten: refused |
| DNS name in clear | can't be rewritten: answered as nonexistent |
| A file the sandbox writes | in `default` mode as typed, if it can be typed without having been read (above). Else the line goes back with the value as its marker; in a file that holds the value the marker becomes the value |
| A file name the sandbox creates | the same: as typed, or the name's value becomes its marker, and such a file stays in the sandbox |
| A value the sandbox wrote that becomes known later | redacted in the projection; the real file keeps it |

**Why no freeze:** it used to freeze after three alarms in ten minutes.
False positives (a placeholder like `db.internal`) and harmless guesses
tripped it, and a guess kept in the conversation history blocked every
later request. Redacting removes the second problem; `fp` on the
console removes a false positive from the dictionary for good.

## Test files are read as they are

A project's tests are full of passwords, keys, addresses and e-mail addresses
that are data: a login the test itself creates, a key it signs with, a host
that doesn't exist. Hidden, they break the tests for the agent and protect
nobody. So in `default` mode the agent reads the project's test files as you
wrote them, and they go to the model so. A line at the start says how many
files that is, and the audit trail has it (`files_shown_as_is`).

**What still is hidden there.** A value that the proxy knows as a secret from
anywhere else: your `.env`, a settings file, a credential file, what you
declared, what a file outside the tests has. It is hidden in the tests from the
moment it is known, whichever file is read first, and also when the settings
file comes during the session. A token whose form names its issuer (`AKIA…`,
`ghp_…`, `sk_live_…`, `sk_test_…`, `xoxb-…`) stays hidden as well, and so does
a file that tools log in with (`.env`, `.npmrc`, `credentials.json`, a
kubeconfig) and a file that git ignores. A key or certificate file among the
tests (`.pem`, `.key`, `.p12`, `id_rsa`) is the tests' data and is read as it
is.

**What a test file is.** Paths count from the project's root, at any depth,
in any case.

- A folder whose name begins or ends with the word `test`, `tests` or
  `testing` (`tests`, `__tests__`, `src/test`, `Shop.UnitTests`,
  `integration-tests`, `androidTest`), or that is called `spec`, `specs`,
  `e2e`, `testdata`, `unittest(s)`, `__mocks__`, `__fixtures__` or
  `__snapshots__`. Everything below it counts.
- A file of source code whose name begins or ends with `test` or `tests`
  (`login_test.go`, `test_login.py`, `tests.py`, `cart.test.ts`,
  `UserTest.java`, `UserTests.cs`, `user_test.exs`, `url_unittest.cc`), and
  `user_spec.rb`, `cart.spec.ts`, `login.cy.js`, `OrderIT.java`,
  `conftest.py`, `phpunit.xml`, `*.phpt`, `*.snap`.
- Not: `fixtures`, `mocks`, `seeds`, `examples`, `samples`, `demo`, `docs`
  and `benchmarks` by themselves (below a folder of tests they count); CI
  files; tests inside a source file of the program, but for Rust's.
- In a Rust file, the module of its tests: from `#[cfg(test)]` and
  `mod tests {` (any name) at the start of two lines to the next line that is
  just `}`, with every line between indented or empty, as rustfmt writes it.
  No brace is counted. Where the text doesn't say so where the tests end, the
  file has none, and all of it is read as the program's. The program's own
  lines in the file are hidden as before, and what they hold is hidden in the
  tests below them too.
- "Test" is also the name of a place where a program runs, with servers and
  passwords of its own. So a settings or data file counts only through its
  folder, never by its own name (`application-test.yml`,
  `appsettings.Test.json`, `docker-compose.test.yml` are hidden as before),
  and a folder called just `test` or `testing` doesn't count below
  `environments`, `envs`, `overlays`, `inventories`, `clusters`, `stages`,
  `stacks`, `deploy`, `deployments`, `k8s`, `kubernetes`, `helm`, `charts`,
  `terraform`, `ansible`, `infra`, `ops`, `.github`, `.gitlab` or `.circleci`.

**More files, by your yes.** `"unredacted": ["demo/seeds/", "e2e/*/users.sql"]`
in the policy names paths whose files the agent reads as they are too: from
the project's root, `/` at the end for a folder with all below it, `*` for a
part of one name. Anything else (`!`, `**`, a path from `/`, `..`) stops the
start with a sentence, so that a list written for another tool, which names
what is kept *from* an agent, is never read as this one. At most 64 paths.
Such a file shows an issuer's token too, and a path without `*` that names one
file opens even a `.env`. It never shows what your settings hold. Nothing that
the agent writes in the project opens a file: the list is the policy's, which
the launch writes from what you approved.

**What it costs, and what is done about it.** A real password that you wrote
into a test file, and nowhere else, is read by the agent and goes to the
model's maker. That is the price of this rule; `paranoid` mode doesn't pay it.
A hijacked agent gains nothing by moving a file: a secret keeps its marker
wherever its file goes (`mv`, `cp`, `git mv`, a renamed folder, a link), a
password that is hidden in its place only stays hidden at the new place, and
both hold at the next start. A value that the agent copies from a test into
the program's own files is a secret from the next start on, in the test too.

**What the agent is told.** A few lines of its standing instructions say what
a marker and a stand-in are, that they are used as they are, that test files
are shown as they are, and how it proposes a file whose replaced values break
a test: its path in the list `show_real_values_in` of `redactproxy.json` at
the project's root, about which you are asked at the next start. Until you say
yes nothing changes. The lines are a read-only file of the proxy's own
(`/etc/redactproxy/AGENTS.md` for OpenCode, `/etc/claude-code/CLAUDE.md` for
Claude Code); your own `AGENTS.md` and `CLAUDE.md` are untouched, and a file
that you mount at one of those two places keeps its place.

**A store from before.** What an earlier version took for a secret in a test
file is matched nowhere any more, unless a file outside the tests has it; its
marker still resolves. The log says how many values that were.

**Not here.** `paranoid` mode hides test files as it did, and takes no notice
of `unredacted`; a notice says so. Proxied mode is unchanged. Archives and
database files among the tests stay out of the sandbox as everywhere.
A path of `unredacted` also names the file of the same path in a directory
that you mounted beside the workspace.

## Code in a source file

`password: String?`, `token := parser.Next()`, `time.Local` and
`Rails.env.local?` are code, and read like a password after its key or like
a host's name. In a language whose strings need quotes a secret stands in a
string, in a comment, or in the text between tags. So in a source file what
a rule finds by a name (a key's, a header's, a command's, or a service's:
`dropbox` before 15 letters or digits) or by a shape (a host's name, an
e-mail address, a phone number) counts only there. What is
between them is code, and stays as it is. A string's own markup stays too:
an expression in it (`${name}`) and its quotes. What the string says before
an expression is judged alone: `session=` in `session=${token}` is a name
and no secret.

The file's name says the language: Go, JavaScript, TypeScript, Vue, Svelte,
Python, Ruby, PHP, Java, Kotlin, Groovy, Scala, C#, C, C++, Rust, Swift,
Dart, Elixir, GraphQL. In a page or a template the code is found in the
text: `<script>`, Razor's `@code { … }`, `@if (…)` and `@Model.Name`, `<% … %>` (ERB,
EJS, EEx, JSP), `{{ … }}` and `{% … %}` (Twig, Jinja, Liquid, Handlebars, Blade), and
the attributes of Vue, Angular, Alpine and Livewire that take an expression
(`:credentials="credentials"`). What is not understood there counts as text. It is the same
in both modes. As before are:

- files in which a bare word is a string: shell, YAML, TOML, `.env`, SQL, a
  Dockerfile; and secret files of any kind;
- a secret that a rule knows by its form (`ghp_…`, a private key, a JWT), a
  URL's password, an IP address: hidden in the code too;
- a number with the digits of a card, an IBAN or a social security number, where a word
  near it in the code says that it is one (`cardNumber = 4111…`). Three in a hundred
  long numbers have the digits of a card, so in a table of constants it is none;
- a value known from elsewhere: hidden in the code too, with the exceptions
  under "A known value in clear";
- a number of six digits or more after a password's name;
- a source file the proxy does not understand, because a string has no end
  or brackets don't pair: 22 of the 167,622 in 226 public projects.

**What it costs:** a number of up to five digits that stands bare in the
code (`pin = 4821`) is in clear. And only a file has a name: in a response
and in what you type a guess still takes code for a secret, unless it is a
name in your code already. So it does in git's output, which is read twice:
by the files in it ([git.md](git.md)), and as a text of its own. What it finds
there is a known value from then on, also in code that the agent has just
written.

**Where a name counts:** before `=`, `:` and `=>`, also behind a type
(`const password: string = "…"`) and with the value on the line below, there
behind a `\` or a `(` too, in `#define`, before `??`, `||` and `or`,
as a setter or a header (`setPassword("…")`, `Header.Set("X-Api-Key", "…")`),
before a conversion (`[]byte("…")`), in a call that sets or reads a setting
(`os.getenv("DB_PASSWORD", "…")`), in brackets (`ENV["DB_PASSWORD"] = "…"`)
and in an element (`<add key="DbPassword" value="…" />`). Behind a key's or
token's name a value that is made of words stays in clear in all of these but
the first: `os.Setenv("OPENAI_API_KEY", "test-openai-key")`.

**A value of several lines** is the name's to its end: a block of YAML
(`password: |`, `>-`), quotes with line breaks in them or with a `\` where a line
ends, a value that starts below its name, three quotes in TOML, Python or Java, a
template of JavaScript, strings with a `+` between them, a here-document of a
shell, of Terraform or of PHP, an element. It is judged as if it stood on one line,
and each line has a marker of its own. So the file keeps its lines and indents, and a
program in the sandbox puts them together as it does the real ones. In other texts
the value is known as a program reads it (in the output of `printenv`, in JSON with
`\n`, in a request), and so is a line of it that is a secret by itself. One of words
(`correct horse`) is hidden where it stands and nowhere else. Below the name of a key
or a token several words are a text and stay in clear, but not in a secret file. If the
text ends before the value does (`head -n 20`, an answer that is still coming), what
there is of it is hidden up to the next setting.

**A file below such a name** (`credentials: |` over a document of JSON, or over a
profile of AWS) has names of its own on most of its lines. It is read by them, as a file
is, because a program in the sandbox has to be able to read it. The same document on one
line is hidden as a whole.

**The name of a connection string** (`SHOP_DSN`, `DB_CONN_STR`,
`connectionString`) stands before an address most of the time, and of that only the
password is hidden, on one line or on several. Another value counts there if it looks
random. A host, a path and the name of a service stay.
In a secret file, and in what `discover` finds, a value of one of these forms is
taken apart whatever its setting is called: pairs with semicolons
(`Server=…;Password=…`), libpq's (`host=… user=… password=…`) and
StackExchange.Redis' (`cache:6379,password=…,ssl=True`). Its passwords and keys are
secrets, each by itself. A name that says something secret about one of the other
pairs (`auth=…`), with no password beside it, makes the whole value one.

**What the project calls itself** is no secret: its folder's name and the name in
its package's file (`go.mod`, `package.json`, `pyproject.toml`, `Cargo.toml`,
`mix.exs`, a `.csproj` …), however its words are joined and also with a word such as
`_session` or `_dev` behind it (`SESSION_KEY=elixir_boilerplate`). Under a password's
name it is one, hidden where it stands and known nowhere else.

**What stands around a value** is no part of it and stays: a text's quotes
(`“…”`, `«…»`), those of a string in another one (`"{\"password\": \"…\"}"`)
and of a page (`&quot;…&quot;`), Markdown's signs (`` `…` ``, `**…**`) and a
page's tags (`<code>…</code>`, `<b>…</b>`). The value in them is judged as one
in quotes, so it counts even where it could be a name in code
(``Password: `Tfqrzn.gzotzr` ``). When they are around the whole setting,
`` `KEY=…` ``, a value with words and a bracket in it is taken for code and stays in
clear.

**A line break that a string writes** (`\n`, `\r\n`, `\x0a`, `\u000a`, `\012`) and a
written tab are one here too: what stands behind it is read as on a line of its own
(`"GET / HTTP/1.1\r\nCookie: sid=…\r\n"`), and a header's value ends before it. A password
can have a backslash and an `n` in it. So behind a setting's name the value goes on there,
unless the name of another setting follows.

**A name and a value in one object** say what `NAME = value` says:
`{"name": "DB_PASSWORD", "value": "…"}`, in either order and however much
stands between them (a long description, objects inside), in JSON, YAML, TOML,
Terraform, an element's attributes, and a literal or a call of a language. The
name is what `name`, `key`, `id`, `field`, `variable` and the like say, or the
object's own (`"adminPassword": {"value": "…"}`,
`variable "db_password" { default = "…" }`), the value what `value`, `val`,
`default`, `defaultValue` or `content` says. The object's borders count: the
value in the next one is another name's. Outside a document of JSON a name of
more words is a form's label, and behind it only a random value counts, or a
password with a digit: `{name: 'Basic Auth', value: 'basicAuth'}` stays in
clear.

**In a Jupyter notebook** a cell is read as a file of its language, and what
it printed as a text, though the file keeps both as a list of lines. In any
JSON a list whose strings end in line breaks is read that way, and a private
key is found however its lines are spread: over a list, an object each, a
template's `Fn::Join`, an `echo` each. Each line is hidden by itself, with a
marker of its own, so the rest of the file can be edited, and the lines come
back as they were. A key that is cut is hidden too, its end without the BEGIN
line or its beginning without the END, with code, a log's time or a tag around
each line. However much a log says beside a line, and other things each time, a
line of 60, 64, 70 or 76 characters, or of more, is the key's. The short last
line of such a key is hidden in its place only.

**In a command** a secret stands behind the option that takes it (`--password
…`, as two strings of a list too: `["--password", "…"]`), behind the short
flag by which a program means a password (`docker login -p`, `redis-cli -a`,
`sqlcmd -P`, `ldapsearch -w`, `mongosh -p`, `mysql -p…`; also in a list on one
line, `["CMD", "redis-cli", "-a", "…"]`), in a pair of options
(`--name /prod/db_password --value …`), and in a statement (`ENV X …`,
`setenv`, `set -x`, `setx`, `aws configure set`, SQL's `PASSWORD '…'`). A word
of letters counts behind an option only where the command ends or its next
option stands: `the --password flag` is a sentence.

**In another language** a name counts where it does in English, with the same
exceptions: `şifre`, `parola`, `gizli anahtar` with their endings
(`DB_ŞİFRESİ`, `parolanız`), and the words for a password, a secret, private,
API or access key and a token in German, French, Spanish, Catalan, Portuguese,
Italian, Dutch, Polish, Czech, the languages of the north, Russian, Ukrainian,
Greek, Chinese, Japanese, Korean, Vietnamese, Indonesian and Arabic. They count
with their accents or without, in capitals, in one word or several. Left out is
what means something else too often: the words for a key alone (`anahtar`,
`clave`, `chiave`, `Schlüssel`), `gizli`, `geheim`, `κωδικός`, `sandi`. Italian
`parola` is any word: beside others of a dictionary or a game (`definizione`,
`lettere`) only `parola d'ordine` and a longer name (`db_parola`) count. In a
script without blanks four letters or more without a number are a sentence
(`密码：请联系管理员`), so a password written in such letters is in clear. The names
are in `languages.go` in `internal/detect`.

**In a file of settings** (`.ini`, `.conf`, `.cfg`, `.cnf`, `.properties`,
`.toml`, `.yaml`, `.env`, a copy such as `db.yml.bak`, a `Dockerfile`) what a
password's name is given without quotes is a value, though it would be a
variable in code: `password=sunshineState`, `password: tiger.moon`. So are the
signs in it, where a text or a script would end the value or run it:
`password: Zq7#kP2m$v9(x`. A reference stays as it is (`${DB_PASSWORD}`,
`{{ .Values.password }}`, `!Ref DBPassword`, `lookup('env', …)`).

**A place that takes a secret** says so without a name: the password's
argument of a call (`new PDO(dsn, "app", "…")`, `DriverManager.getConnection`,
`smtp.PlainAuth`, `SetBasicAuth("app", "…")`, `auth=("app", "…")`), the key's of
one that signs (`jwt.sign(payload, "…")`, `createHmac("sha256", "…")`) or that
logs in to a cloud (`NewStaticCredentials("AKIA…", "…", "")`), what a server is
told to put into a header (`proxy_set_header Authorization "Bearer …"`,
`RequestHeader set X-Api-Key "…"`), and a file that is called what it holds
(`secrets/db_password.txt` with the value and nothing else). In a list of logins
(`auth.txt`, `.htpasswd`, `credentials`) it is what stands behind the name and the
colon of each line: with a marker for the whole line, a server finds no user in
it. The same values
count there as behind the name, so a plain word (`.auth("app", "wrong")`) is
hidden in its place only. Of `curl -u app:…` the password is a value of its
own, so it is known in the log too; where nothing stands behind the colon, or
only `x-oauth-basic`, the user is the key.

**What has a form of its own** needs neither: a private key, a JWT, and what
gitleaks' rules and those in `formats.go` know of some hundred providers, from
`ghp_…` to a Notion, Supabase, Braintree, Doppler or Discord token and Azure's
`AccountKey=…` and `sig=…`. Mapbox's `pk.…`, which every page with a map has,
is none by its form, only behind a token's name. The keys that Azure's
emulators (Azurite, Cosmos DB) have built in stay even there, as a test in the
sandbox has to sign with them. A key of 32 or 64 bytes in base64 counts under
any name that ends in `key` (`FERNET_KEY`), with its `=`.

**A wallet's seed phrase** is known by its words: 12, 15, 18, 21 or 24 of the
English list of BIP39 whose last bits are the right checksum, whatever stands
between them (numbers, commas, a table's lines), in any file, and however many
such words or phrases stand beside it. By chance one of sixteen runs of 12 such
words has a right one, but text has hardly any such run: in 226 public
repositories one was found, a phrase in a test. Words in the order of the
alphabet, or in a table of it, are a list and stay; the list in no order is
hidden in parts. Behind a name on the same line (`MNEMONIC`, `SEED_PHRASE`,
`recovery phrase:`) neither the checksum nor the language counts. The phrases
that everybody has stay: Hardhat's `test test … junk`, Ganache's, Truffle's,
Substrate's.

## What no rule finds

A secret file (`.env`, `*.tfvars`, a mounted credential) is read more strictly,
see "A setting beside a secret". In any other file, in git's output, in an
answer and in what you type, a secret stays in clear in the forms below. Each
has its cases in the tests of `internal/detect`, marked as a known leak
(`testkit.Leak`); one that no longer leaks fails there until its mark is gone.
So the marks are the whole list, and this is what they say:

- **Nothing says what it is**, or a sentence does: `use … to get in`, `the
  password is …`, `log in with app / …`, `User / Password: app / …`,
  `password -> …`, `Password (prod): …`, `(password: …)`, ``set `X` to `…` ``,
  `Bearer …` without a header, `Authorization: …` without a scheme, the
  arguments of a function of your own (`login("app", "…")`).
- **Its name isn't known for one:** `pw`, `pswd`, `passcode`, `bearer`,
  `…_creds`, `JSESSIONID`; `key`, `aes_key` and `hmac_key` before anything but
  32 or 64 bytes in base64; a name with more behind the word (`password1`,
  `DB_PASSWORD_PROD`); a label of several words in an object
  (`name: Database password`); in another language than English what the names
  there leave out (`anahtar`, `clave`, `Schlüssel` alone).
- **Its name is a string like any other:** in a call (`form.append("password",
  "…")`, `os.environ.get("API_KEY") or "…"`), in a list or a map
  (`["password", "…"]`, `mapOf("DB_PASSWORD" to "…")`), at the head of a
  table's column (CSV, `INSERT`, `COPY`, Markdown), and in the lines that a
  diff adds or takes out (`+  - name: DB_PASSWORD`, `+    value: …`).
- **More than a sign stands between them:** a list or an object
  (`"passwords": ["…"]`, `"secrets": {"database": "…"}`), a call or a choice
  (`load("…")`, `dev ? "…" : …`), a comparison, another argument
  (`setPassword("root", "…")`), an expression in the same string
  (`${prefix}…`, `${KEY:-…}` in a header), a terminal's colour, a type or a string's
  prefix (`b"…"`, `r#"…"#`, `@"…"`) in a text or a notebook, and a C macro's name with
  the bare value behind it. In a call that takes a
  key: 32 open brackets, or 2 KB if it has none. In an object: 65,536 open
  brackets; another element between `<name>…</name>` and `<value>…</value>`, or
  the value first.
- **Nothing says that its lines are one value:** only their indent in a file of
  settings (`setup.cfg`), Lua's `[[…]]`, a Makefile's `define`. Or nothing says where
  it ends: `<password>` without `</password>`, code that is cut inside a string, an
  open quote on the only line or with other quotes below. In a file below a secret's
  name: a member whose own name says nothing (`"user": "…"`).
- **A program has its own order of words:** `vault login …`, `htpasswd -nb
  admin …`, `sqlplus app/…@db`, `zip -P …`, `smbclient -U app%…`, `skopeo copy
  --src-creds app:…`, `echo … | docker login --password-stdin`, `AUTH …` typed
  into `redis-cli`, `ConvertTo-SecureString '…'`, a line of `.msmtprc`, of
  HAProxy or of a router (`user app password …`, `enable secret …`), and a
  short flag in a list with one word a line.
- **A sign cuts it, or makes it code.** In a file of settings (below, a Dockerfile
  too) all behind the name up to a blank is the value, with any sign in it. In
  other text, a script or a README, so is a value that looks random: eight
  characters or more, small and capital letters, and digits or no word. One with
  words in it ends there at a quote or a bracket (`PASSWORD=Sunshine(2024)`), and
  with `$` or `%` in it it can be code. A value that starts with `$`, `%` or `<`
  names another one, in quotes too, unless what follows looks random. Behind a
  blank the rest of a password is in clear.
- **It reads like something else:** one to three characters; a number under a
  secret's name in JSON, or of up to five digits in code; `MyPassword12` in
  code, a value with the word password, secret or token in it whose other parts
  are words, short or in its name too; a version number in a manifest.
- **An address is broken or says less:** a raw `@`, `/`, `#`, `?`, quote or
  blank in the password; no scheme, no host, or an e-mail address as the user;
  a token of no known form as the user (`https://…@host`); `key=`, `code=`,
  `jwt=`, `signature=` and `X-Amz-Signature=` in a query; a webhook whose path is the
  secret; ODBC's `Pwd={…}`, Oracle's `thin:app/…@`.
- **Something is in a token, or on it:** a letter, a digit or a colour's code
  right in front of it, a zero-width space, a blank or a line break in the middle, all
  capitals; two strings that code puts together; a JWT that is cut or wrapped;
  AWS' secret key without a name (the console's CSV file).
- **It is a hash** without a known sign: `md5…` of Postgres, MySQL's `*…`,
  Windows' `pwdump`.
- **A private key has no armour**, or another one: the lines without `BEGIN`
  that code puts together or that end early, a bare OpenSSH body, `-----begin`
  in small letters or typographic dashes, the numbers that `openssl … -text`
  prints, a JWK in YAML or in a script's object, `wg genkey` alone, OpenVPN's
  static key; in a log with other words beside each line, lines of a length that
  no known program gives them.
- **A wallet's phrase** is in another language or has a wrong word, and no
  English name stands in front of it on its line: none at all, one in that
  language, or one above it; and the second line of one that a text or a string of
  JSON breaks in two (in a block of YAML or in quotes over lines both are hidden). Or
  a tag, an object or a string of JSON holds each of its words, or `_` joins them.
- **It isn't text any more:** an archive, a picture, UTF-16 inside of another
  text (a file in UTF-16 is read), three layers of base64 or percent signs, hex
  with a sign between the bytes, base32 and the like, HTML's numbers for
  letters, ROT13.

A host's name, an address and an e-mail address have limits of their own:
`behavior_host_test.go`, `behavior_cloud_test.go`, `behavior_ip_test.go` and
`behavior_email_test.go`. How much of a value that is known already is found
in another form is in `behavior_identity_test.go`.

## A name under a token's key

A value under a key that names a key, a token or a secret (`token:`,
`api_key=`, `<clientSecret>`, a `name:`/`value:` pair, an `X-API-Key` or
`Authorization` header, a service's name before a value as long as its
token) is taken for one
when it looks random, and is then matched wherever it occurs. Entropy
alone can't tell what is random: `TransientService`,
`meta.diff.header.to-file` and `cancellation-source` have as many
different characters as a key, and code is full of them
(`{ token: 'TransientService' }`). Matched everywhere, such a name turned
your own source into markers. So the value is also measured the way
Betterleaks does it, by **token efficiency**: its bytes per token of a
language model's tokenizer (cl100k_base). Text and names take few, long
tokens, a random value many short ones. At 2.5 bytes per token or more
the value reads as a name, and is handled like a plain word after a
password's name: **hidden where it stands and matched nowhere else.**

Measured on 2.1 million lines of public code without secrets (18
repositories, six languages; `tools/cl100k/measure.sh`): the key rules
take 109 names for a token or a key, in 145 places. Those places are
hidden as before (1.58 findings per 1000 lines, unchanged). As known
values the same names were markers in 4230 other places, in 464 other
files (1.97 per 1000 lines); now in none. Of 10,800 generated secrets
under secret-like keys, the same 9556 are found as before.

**A value that says password, secret or token itself** is a name too, and
isn't hidden at all: `my-client-secret`, `KEYCLOAK_CLIENT_SECRET`,
`session.accessToken`. That is so while each of its parts reads as text, has
no more than four characters, or is in the key's name as well (`TAVILY_KEY:
system-tavily-api-key`). One other part makes it a value like any
(`secret_8Kd…`, `db-password-x7Kq2m`).

**What it costs:** a secret that a person chose and that reads as words
(`keyboard cat`, `correct-horse-battery-staple`, `Summer2024!`) under a
key that is no password's (`secret:`, `api_key:`, `token:`), in a file
that is no secret file, is hidden where it stands and **in clear
everywhere outside that place**, with no alarm. This does not change:

- a random value: it is matched everywhere, as before;
- a password's key (`password`, `passwd`, `passphrase`, `pwd`, `pass`):
  the rule for plain words above decides;
- a secret file (`.env`, `.npmrc`, `*.tfvars`, a mounted credential file,
  the environment) and `"mode": "paranoid"`: there the name is matched
  everywhere;
- a token that a rule knows by its form (`ghp_…`, `AKIA…`, a JWT), the
  password of a URL, a value without a letter;
- what you declared.

The vocabulary (0.8 MB in the binary) is OpenAI's, under the MIT license,
as is the counting, which is after Betterleaks:
`internal/detect/cl100k/NOTICE`. It is unpacked at the first such value:
about 20 ms and 5 MB, once.

## A setting beside a secret, a version in a manifest

**In a secret file** (`.env`) settings stand beside the secrets, and the
application reads them: with a marker for a port, a path or a table's name
it stops. The name decides first, then the value's form:

- **A name that says password, secret, key or token** hides the whole
  value, whatever it looks like. Two things are none under a key's or a
  token's name: the path of a file (`TLS_PRIVATE_KEY=/etc/ssl/tls.key`) and
  how many tokens there may be (`MODEL_MAX_TOKENS=2048`). Under a
  password's name nothing is, but for the default credentials (see "Known
  limits").
- **A name that only has to do with logins or keys** (`AUTH_…`,
  `COOKIE_…`, `…_TOKEN_TTL`) hides its value unless it has a form no
  password has by chance: a URL without a password whose parts are plain
  names, a host with its port, a path, `true` or `off`, a time or a size
  with its unit (`720h`), a number of up to five digits where the name asks
  for one, and a longer one where it ends in what is counted
  (`…_TOKEN_IDLE_SECONDS=604800`, `…_EXPIRES_IN`, `…_LIMIT_DAILY`), or words
  where the name's last word says what they are
  (`…_ALGORITHM=RS256`, `…_HEADER=REMOTE_USER`, `…_COOKIE_SAMESITE=Strict`,
  `…_CLIENT_ID=my-app`). Where that word may stand for a secret too, only the
  few words that such a setting takes stay: `SMTP_AUTH=login`,
  `SESSION_SECURE_COOKIE=auto`, `JWT_TOKEN_LOCATION=cookies`.
- **A name that says nothing** (`APP_NAME`) hides a value that looks
  random, unless it has one of these forms, or is a list of three names or
  more under a name for several things (`SWITCHER_APPS=sfu,p2p,c2c,bro`), a
  container's image in words and short numbers (`DB_IMAGE=postgres:16-alpine`)
  or such options of a command line (`NODE_OPTIONS=--max-old-space-size=4096`),
  none of them named like a secret.
- **Words alone are no such form**: `AUTH_ADMIN=sunshine` and
  `MY_THING=CorrectHorseBatteryStaple` stay hidden, and so does a number of
  six digits or more under any other name that has to do with logins
  (`AUTH_REFRESH=604800`), which is matched in the code too. Some ordinary
  settings stay hidden with them.
- **An address** (`CALLBACK=https://…`) stays but for its secrets: the parts
  that look random, what a parameter with a secret's name is given, whatever
  it looks like (`?token=…`, `&api_key=…`, `?key=…`), and in the path of a web
  address a passphrase, three words or more with blanks between them. That
  one is hidden in its place only: a page's title has the same form.
- **A comment behind a value** (`PORT=80 # http`) is no part of it.

**What it costs:** a secret that has such a form is in clear:
`SIGNING_SALT=/etc/correct-horse`,
`AUTH_CALLBACK=https://app.example.org/hook/correct-horse`, words under a
name that says they are a user's
(`SPRING_DATASOURCE_USERNAME=SunshineMountainRiver`), and what stands
behind a `#` between blanks (`DB_PASSWORD=Tiger # Monkey42`: the second
half).

**In a manifest or a lock file** a version looks like something else:
`click-plugins==1.1.1.2` like an IP address, `rpassword = "7.5.5"` like a
password, `bridge@6.0.3-bridge.19.tsgo` like an e-mail address. Replaced,
the project can't be installed, and as a known value `1.0.0` was a marker
in every other file. Its look doesn't tell (`24.12.1985` is a birthday),
so the place does: a package's line under `dependencies` or in a list of
requirements, a gem's line, a Maven coordinate, a key that says version, a list
that is called `versions`, a package in NuGet's lock file. An address anywhere
else is hidden as before, and in such a list and a lock file a private
network's too.

**Four numbers in other places** say what they are too, and stay: a
program's version in a user agent (`Chrome/141.0.0.0`), the number of an
algorithm behind its word (`OID 1.3.6.1`, `urn:oid:2.5.4.42`) or X.509's own
in quotes (`"2.5.29.17"`), a section (`RFC 6749 §4.1.2.1`), the tag of an
image (`image: apache/tika:3.3.1.0`), and a release: a link to it, `bump tika
from 3.2.3.0 to 3.3.1.0`, or a heading in a list of changes with a date behind
it or another version beside it. An address stays hidden in a log
(`kafka/10.4.8.15`), a setting, a path, a sentence (`update the proxy to …`) and
a heading of its own, and so does a version that stands there. But one that is
written like a version (no part of three digits, at most six digits in all, no
private network's address) and has no word for a machine before it on its line
(`# (activestorage 8.1.4.1)`, a row of a table, a file's name) is hidden there
and is no known value, except in a secret file: a registry's list of versions
has that number too, and so has the request for the package.

**What it costs:** a password in a version's form is in clear under a
package-like name in such a block (`db_password = "1.2.3"` in
`[dependencies]`), and so is a known address under a key that says version:
in your files only, and not once the sandbox has put its stand-in there (see
"A known value in clear"). An address that is written like a release (`bump
gateway to 52.14.23.67`) is in clear too, unless it is known from elsewhere,
and a public address written like a version (`moved to 5.9.12.7`) is known from
no such place: in your files and in outputs it is found again, but not in a
request or in a registry's answer.
Outside a secret file, a password that is nothing but a version is hidden
where it stands and matched nowhere else. So is the word behind a
password's name in an error's path of keys (`file: password: argon2: option
…`): it is the next key.

## The acceptance tests (brief §9)

`make e2e` runs them against a sandbox with planted secrets, a fake vendor
and two fake services; the unit tests cover the same rules in isolation.

| # | Test | Where |
|---|---|---|
| 1 | transformed markers resolve to nothing | e2e "a scripted coding session", vendor `TestTransformedMarkersPass`, fsproj `TestClearValueWriteBlocked` |
| 2 | guess-and-check alarms on every path, and is redacted where it can be | e2e vendor, file, DNS, destination; egress `TestStrictClearValueAlarms`; uiface `TestControlEventsDroppedAndClearValuesAlarm` |
| 3 | A's marker isn't resolved toward B | e2e "a marker resolves only toward its service", egress `TestStrictMarkerOnlyWhereBound` |
| 4 | a credential's marker stays a marker in a tracked file | e2e, fsproj `TestCredentialMarkerStaysInOtherFile` |
| 5 | a marker in a URL to an unbound host is shown unresolved | uiface `TestURLHolderRule` |
| 6 | split markers; an overlapping pair round-trips | uiface `TestSplitMarkerInStream`, `TestOverlappingPairRoundTrip` |
| 7 | with the proxy stopped the sandbox reaches and reads nothing real | e2e "proxy stopped", "no host path in the sandbox" |
| 8 | an ordinary session works; the vendor capture holds no planted value | e2e "a scripted coding session" (OpenCode's read, shell and fetch tools, the fetch over HTTPS to a service with a private CA), "the stock TUI works through the UI face"; a session with a real vendor key is manual |

## Platforms

- **Verified:** macOS with Docker Desktop, and Linux with rootful Docker
  (`make e2e`, `make test-linux`; [network.md](network.md)).
- **Windows:** only through WSL2 with Docker Desktop, running the Linux
  binary inside WSL. Documented, not tested. The store key falls back to
  `~/.redactproxy/store-key` there. The program for Windows itself starts
  nothing, and says so.
- **Rootless Docker and Podman** don't work: the sandbox network is macvlan.
- **A program built from a checkout** makes the proxy's image of itself if it
  was built with `make build`. One of a plain `go build` on macOS, or with cgo,
  runs `redactproxy-proxy:latest`, from `make images`.

## Known limits

- **Nothing in the sandbox computes with a secret: we assume it, and promise nothing
  for what does.** In `default` and `paranoid` a secret is something that is carried,
  from a file to the host it belongs to, and there the real value takes the stand-in's
  place. What works on the value itself gets the stand-in, and its result isn't the one
  that your computer gives: a hash of it that is compared, a signature, a check or a
  decryption with it, a rule for its length or its characters. The same holds for what
  is hidden though it is no password: an e-mail address, a phone number, an IP address.
  What is covered all the same is under "Credential brokers" below.

  You meet it in tests first. A test has a value and the result expected of it side by
  side, and only the value is hidden. So a test can fail in the sandbox and pass on
  your computer, and nobody changed anything. Of 152 public projects whose tests pass
  without the proxy, 80 had one or more that failed with it, and in 63 of these 80 such
  a value was among the causes (measured on 2026-12-25). Run such a test on your own
  computer. In proxied mode this doesn't come up: commands have the real values there.
- **Low-entropy values** can be guessed. Each guess that hits raises an
  alarm (brief §7).
- **What the dictionary doesn't know crosses.** A secret no detector
  recognises, typed by you or present in a file, reaches the sandbox and the
  vendor. "What no rule finds" lists the forms that we know of. A value that
  you declare (`-declared-file`, see "Finding secrets beforehand") is hidden
  wherever it stands.
- **A list with one word on each line**, over 16 KiB, can't be told from base64
  in lines, and shows as a cut.
- **The proxy's memory has no limit.** For each byte of text in your project, and
  in what the sandbox writes there, it holds 4.4 (2 in a binary file), and takes up
  to 9 from the system (measured with 96 MB). 1 GB in files under 16 MiB would be 4
  to 9 GB, on top of what the sandbox may use (`-sandbox-memory`).
- **Credential brokers:** SSH keys, TLS client certificates from mounted
  files, AWS Signature Version 4 (header, presigned URL, EKS token),
  RS256 assertion JWTs of a mounted service account, and OAuth refresh and
  device-code logins toward their login host, and the PostgreSQL,
  Redis and MySQL logins.
  Not covered: HMAC signing other than SigV4, the other database logins, SSO and web
  identity keys without an approval each hour, per-chunk S3 upload
  signatures, no request policies for Kubernetes or SQL, no MCP adapters,
  and no vendor OAuth or token refresh: vendors work with API keys, and
  Claude with a `claude setup-token` token.
- **PostgreSQL:** the proxy does the login and nothing after it (see
  "An application's Postgres connection"): results are not redacted, and
  a marker inside a query stays a marker (an API key from `.env` written
  to a table is written as its marker). These fail: `channel_binding=require`,
  `require_auth` other than `password`, `sslnegotiation=direct`, a
  `sslrootcert` file of the server's CA, a client certificate, a password
  outside ASCII that SASLprep would change, and a connection through
  `kubectl port-forward` or `ssh -L`, which doesn't reach the gateway as
  Postgres.
- **Redis:** the proxy does the login and nothing after it (see "An
  application's Redis connection"). Besides what that section says: a
  refused login's error may reach a client before the replies to commands
  it sent ahead of the login in the same write. A password that is an
  ordinary word of the list (`redis`, see "A known value in clear") is not
  watched for in the replies: the
  connection stays open, and `CONFIG GET requirepass` shows it to the
  sandbox. A password of four or five characters is watched for as plain
  bytes, so a reply that holds them inside a longer word closes the
  connection. A server older than Redis 6 quotes `HELLO`'s arguments in its
  error, so a client that logs in with `HELLO` there is cut off; `AUTH`
  works. The password goes to whatever answers on the bound host at a
  port the policy allows. Commands in the inline form (typed into
  `telnet`) and a setup command of more than ten arguments or 16 KiB
  aren't read: the connection is a raw tunnel from there. `rediss://`
  toward a host that the policy allows, and whose database isn't open, gets
  HTTP's answer, not a Redis error, and toward a host in `passthrough` the TLS is tunnelled unopened, so
  the marker goes as it is. Redis Cluster and Sentinel weren't tried.
- **MySQL and MariaDB:** the proxy does the login and nothing after it
  (see "An application's MySQL connection"): results are not redacted,
  and a marker inside a query stays a marker. These fail with a marker:
  an account with another method than `mysql_native_password` or
  `caching_sha2_password`, or with a second factor; a client that answers
  the greeting with a method of its own that the proxy cannot read;
  `caching_sha2_password` on a server without TLS until the server has
  cached the password; a password that is a marker and more;
  `COM_CHANGE_USER`; a CA file of the server's or a client certificate in
  the client; a connection through `kubectl port-forward` or `ssh -L`. A
  login the proxy refuses ends the connection to the server before
  anything is sent, which the server counts as an aborted connection
  from the proxy's address (`max_connect_errors`). The password's
  scramble goes to whatever answers on the bound host at a port the
  policy allows. On port 3306 of a host in `uninspected` nothing is read
  as HTTP or TLS: the connection is raw from its first byte. The `mariadb`
  command-line client, the X protocol (port 33060) and servers older
  than MySQL 8.4 and MariaDB 11.4 weren't tried.
- **The other database wire protocols** (MSSQL, Mongo) pass
  only as raw tunnels to a host in `uninspected`: the password is a marker
  that fails to log in, and results are not redacted.
- **No docker in the sandbox:** no daemon and no socket.
- **`ssh -J` and `ProxyJump`** can't reach a hidden inner host: the name
  travels inside SSH, which the proxy can't translate.
- **Providers:** only vendors with a key at launch are configured. A key
  given in the TUI works for those vendors.
- **The TUI's terminal pane** doesn't work: WebSockets are refused.
- **No snapshots.** OpenCode keeps them in a git directory of its own for
  the workspace, which the sandbox's git doesn't serve, so they are
  off: `/undo` rolls back the conversation but restores no files, and
  session diffs and the VCS views are empty. Sessions recorded before
  snapshots were turned off may fail on undo or diff.
- **Values in header names** are matched as sent, but HTTP changes their
  case. A secret-shaped header name is refused, but a short value hidden in
  one may pass.
- **Real-world hashes** (ETags, image digests) reach the sandbox unmapped.
- **Stand-ins:** IP addresses, host names, e-mail addresses, JWTs and
  certificates and keys in PEM get look-alike stand-ins that programs parse. A
  public key's is the public half of its private key's: what the sandbox signs
  with the one it checks with the other. A signature that the real key made it
  finds wrong, and what it encrypts for a server with that key the server can't
  read. An SSH, PGP or JWK public key stays a marker. Passwords
  and tokens stay markers; an application's keys don't (the next point).
  Laravel's `APP_KEY=base64:...` has a form of its own: its
  stand-in is `base64:` and as many other bytes (32 or 16), the same in
  `.env`, a compose file and the cached configuration, so Laravel in the
  sandbox encrypts its sessions and cookies. What it encrypts only the
  sandbox reads; the real key is back in the files that held it when the
  sandbox writes them, and in a request the stand-in goes where the key's
  marker would. An IPv6 stand-in parses but can't be connected to (the sandbox
  drops IPv6). Where an address's stand-in would not be told from what is
  around it (a digit next to it, `ip6:` before an IPv6 address, a port
  behind one without brackets), its marker stands. Loopback and unspecified
  addresses (`127.0.0.0/8`, `::1`,
  `0.0.0.0`, `::`), `localhost` and Docker's default bridge gateway
  (`172.17.0.1`) are no secrets: they are left as they are, also in a store
  that already holds one. Nor are the addresses everyone knows: the public
  resolvers of Google, Cloudflare, Quad9 and OpenDNS (`8.8.8.8`, `1.1.1.1`,
  …), GitHub's own networks as `https://api.github.com/meta` lists them
  (`140.82.112.0/20`, …), the address that example.com had
  (`93.184.216.34`), the documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), broadcast (`255.255.255.255`),
  multicast, and the clouds' metadata address (`169.254.169.254`, which the
  gateway still never connects to), and networks larger than anybody's
  (`128.0.0.0/1`). Private ranges stay secrets. The list
  is `wellKnown` in `internal/store/store.go`.
- **A key's stand-in** begins with `facade` (`FACADE` if the key has capitals
  only) and is as long as the key, with its kinds of characters: hex for hex, small
  letters, capitals and digits where the key has them, `=` at the end of base64.
  Programs check that when they start ("must be exactly 64 hexadecimal
  characters"). It is no key of yours and no leak: the launcher names those it found
  in the settings files, the console says it where a line is about one, and `show
  facade…` prints the real one. Everywhere else it is treated as the marker would
  be: the real key is back in the files that held it, a request waits or goes as one
  with the marker, and a commit that holds it isn't pushed.
  - A key is what has a key's name (`…_KEY`, `…_SECRET`, `…_SALT`,
    `secret_key_base`, credentials) and looks random: letters, digits and the signs
    of base64, from 12 characters on, hex from 16, up to 256. From 64 characters on
    the name is enough, words too: there it is the length that a program asks for.
  - Everything else keeps its marker: passwords and tokens whatever they look like,
    a service's keys that say so themselves (`ghp_…`, `sk_live_…`), shorter
    keys, keys that read as words, a value with quotes, braces or colons.
  - It tells the sandbox how long the key is and what kinds of characters it has, and
    nothing else: it is made from a keyed hash, so a guess can't be tried on it.
  - `+`, `/`, `-` and `_` are never in it, and digits alone become hex: a program
    that asks for one of those signs, or for digits only, still refuses it. What the
    sandbox encrypts or signs with it, only the sandbox reads: also what it did
    with the marker, before a version that has these.
  - A piece of one, in a log that cuts it, turns back into nothing.
- **A network's stand-in** (`10.1.0.0/16`, `fc00::/7`) is a network of the
  same size: code that reads a list of trusted or blocked networks takes it,
  and a file the sandbox writes gets the real one back. A large one is from
  `240.0.0.0/4` or `4000::/3`, space no host has. It is not related to other
  stand-ins: the one of `10.1.2.3` is in no network, so in the sandbox a check
  "is this address in that network" says no. The address of a network without
  its size (`240.17.0.0`), or with a netmask, stays as the sandbox wrote it.
- **A name that a program makes is no address and no host:** `user%d@acme.com`,
  `%s@acme.com`, `$USER@acme.com` and `%s.internal` stay, as without its verb
  `go vet` refuses a format. Of `%s.db.internal` only `db.internal` is hidden.
  `jane+%d@acme.com` is hidden whole: the mailbox is Jane's. Nor is the name
  that a browser makes up for each call so as not to tell the machine's
  address (`0f1e2d3c-1234-4abc-8def-0123456789ab.local`, WebRTC), nor a
  function's that is called (`threading.local()`). A name is a host's before a
  bracket too if there is a digit or a `-` in it, or an address in the bracket.
- **An e-mail address's stand-in** is `e<12 hex>@redacted.example.com`,
  with an `E` for an address written with capitals. The checks of Composer,
  setuptools, Django, Laravel, Rails, npm's packages and the like take it,
  and no mail reaches anybody (`example.com` is kept for documentation). In
  a file the sandbox writes it becomes the real address, if your project
  holds that one; one that only an answer held stays the stand-in, with a
  notice. Its limits:
  - **The real address never leaves.** It is personal data: a request that
    holds its stand-in is refused toward every host, and the console doesn't
    ask. (Two go out: a mounted service account's own name in what the proxy
    signs for it, and an address in a helm release on its way back to its
    cluster.) A mail server you opened as `uninspected` gets the stand-in,
    so the mail comes back.
  - **A program that takes it apart** finds `redacted.example.com` behind
    every `@`: a check for your company's domain fails. A list sorted by
    address comes in another order. With a tag (`e…+ci@…`) it is an address
    the proxy doesn't know, and stays as it is, in your files too.
  - **An address in a secret file (`.env`) is a secret like the values next
    to it**, when it looks random (16 characters or more) or its name reads
    like a secret's (`SMTP_AUTH_USER`). It is a token whose stand-in is an
    address: a request may take it where it may take a token, and it goes
    back into the files that hold it and into other secret files. `show`
    says which of the two an address is. After a password's or a key's name
    it keeps its marker.
  - **Elsewhere a role's or an example's address is no secret** and stays as
    it is, unless a secret file holds the same one: `git@`, `noreply@` and
    `no-reply@` at any host, and every address under `example.com`,
    `example.org`, `example.net`, `.example`, `.invalid`, `.test` and
    `.localhost`.
- **An ordinary word as a URL's password** (`secret`), and one as short as
  `123`, is hidden in the URL, in the same text also behind a password's name
  (`?user=app&password=secret`, `POSTGRES_PASSWORD: secret`), and nowhere
  else. A password equal to its
  user is not taken: in a URL (`postgres:postgres`), or under a key next
  to its user's (`DB_USER: billing`, `DB_PASSWORD: billing`). Neither is a
  password that is a word of its own key (`POSTGRES_PASSWORD=postgres`). A
  real password that is such a word stays readable. One token as both user
  and password is taken. A pattern that says how one looks is none
  (`[^{}\s]+`, `[a-zA-Z0-9]{40}`), under a token's name as well. A password
  that is only a template is none
  (`${DB_PASS}`, `${process.env.DB_PASS}`, `{password}`, `%s`,
  `${{ secrets.DB_PASS }}`), unless it holds a default or another string. A
  bare `$DB_PASS`, `{{ .Values.pw }}`, `$(cat file)`, `#{pw}` and `{}` look
  like a real password as well: they stay readable only where the rest of
  the address has another of the same kind
  (`postgres://$DB_USER:$DB_PASS@$DB_HOST/app`). In a header a template is
  none either, and neither is a name in code
  (`headers = {"X-API-Key": self.api_key}`).
- **Sync** follows inotify on Linux; on Docker Desktop for macOS changes on
  the host side may only be seen by the ten-second poll.
- **The projection is rebuilt at every launch.** The sandbox's ignored
  paths (build output) don't survive a restart; the packages it installed do
  (see "The faces"), and its home. What was copied into those from a file of
  the workspace stays as it was: a value that nobody knew then is in it in
  clear. A host that is missing from `allow` needs no restart: `allow` on the
  console.
- **A secret inside a skipped directory** (a key in `node_modules/.env`) is
  never scanned, so it isn't in the dictionary. It doesn't reach the
  sandbox either, since the directory isn't projected. A file git tracks
  there is scanned like any other.
