# redaction proxy: why a newcomer can't install it, and what would fix it

Date: 2026-12-18. Branch read: `live-projects` at `98de9c4`. Nothing in the repo was changed.

How this was done: the docs and the launcher's code were read; the binary was built into the scratchpad and only its help texts were run. Not done: `make images`, `launch`, any Docker command, any download. So image build time is not measured here (the repo says "several minutes", `docs/install-with-an-agent.md:44`; the earlier review in `demo/ux-review/REPORT.md` estimated 5 to 15 minutes), and messages that only appear with Docker running are quoted from the code, not from a screen. Whether the GitHub repository is public was not checked.

## Verdict

1. The product is fine once it runs: `launch` needs no flags, makes its own key, remembers settings. The trouble is everything before the first `ready:` line.
2. A newcomer needs four tools installed (Docker, Go 1.26+, make, OpenCode at exactly 2.2.7), a git clone the README never mentions, a 2.5 GB local image build, a manual PATH edit, an exported API key, and two terminals. That is 9 steps and about 7 decisions before the first prompt. Comparable tools need 2 or 3 commands.
3. Nothing checks the setup. Each missing piece shows up as a raw Docker or flag error, printed as a JSON log line.
4. Three changes remove most of it without touching the security model: ship a binary (Homebrew tap and install script), let `launch` build the missing images itself from files embedded in the binary, and replace the second-terminal command with `redactproxy tui`. None of these needs a published image, an auto-approval, or a wider default policy.

## 1. The newcomer's path today

### Steps

| # | Step | Where it is said | What the newcomer needs or must decide |
|---|---|---|---|
| 0 | Pick one of three ways in | `README.md:24-31` | The two side paths (agent-driven setup, Zed) come before the main one. The Zed path says "not yet tried with Zed itself" (`README.md:28-29`). |
| 1 | Install Docker, Go 1.26+, OpenCode 2.2.7 | `README.md:33-34` | One sentence. No links for Docker or Go, no platform list (it is only in `docs/opencode.md:752-759`: macOS with Docker Desktop, rootful Linux; rootless Docker and Podman don't work, Windows only through WSL2). `make` and `git` are needed and not listed. |
| 2 | Clone the repository | nowhere | The quick start starts with `make images build` (`README.md:39`). No `git clone` line. |
| 3 | `make images build` | `README.md:38-41`, `Makefile:3-4,29-31` | Two Docker builds, about 2.5 GB, seven pinned downloads (`deploy/opencode.Dockerfile:15-72`). The claude path adds `make image-claude`, another 3.2 GB (`docs/install-with-an-agent.md:81-84`). |
| 4 | `export PATH="$PWD/bin:$PATH"` | `README.md:40` | This shell only. A new terminal (step 8 needs one) has no `redactproxy`, though the printed TUI command doesn't need it. The lasting fix is only in the agent guide (`docs/install-with-an-agent.md:55`). |
| 5 | `export ANTHROPIC_API_KEY=...` | `README.md:46` | Which key, where to get one, and that it must be exported again in every new shell. Subscription users need `claude setup-token` and `CLAUDE_CODE_OAUTH_TOKEN`, which is only in `docs/opencode.md:79-106`, with a terms warning. |
| 6 | `cd your-project && redactproxy launch` | `README.md:47-48` | First launch: the keychain item is created, the workspace is scanned, the question about credential files is asked (below), the sandbox image is built, the self-test runs. |
| 7 | Answer the credential-files question | `internal/launch/saved.go:176-181` | A yes/no about `~/.kube/config`, `~/.npmrc`, `~/.aws/credentials` and others, in the project's own vocabulary. |
| 8 | Open a second terminal, go to the project, paste the printed command | `README.md:51-52`, `internal/launch/agent.go:55-56` | `OPENCODE_PASSWORD=$(cat ~/.redactproxy/<project>/ui-password) opencode --server http://127.0.0.1:7100`, and it must be run in the project directory. |
| 9 | In OpenCode, pick a provider and model | `docs/opencode.md:91-92` for the subscription path only | `/connect`, **Claude Agent**, `/models`. The README doesn't say it. |
| later | Type `allow github.com` on the console; write a policy file for a database | `README.md:57-70` | github.com is blocked at first. A database needs a JSON policy file before the first login. |

For Claude Code in an editor, replace 8 and 9 with: install Zed, edit its `settings.json` with the block `launch` prints (`internal/launch/agent.go:84-93`), open the project, start a thread. There is no way to use Claude Code's own terminal UI.

### Prerequisites, complete list

- Docker Desktop (macOS) or rootful Docker with macvlan (Linux), running, with `docker compose`. Nothing checks this before work starts (`docs/network.md:143-149`).
- Go 1.26 or later, on the host, only to build one binary (`go.mod:3`, `Makefile:4`). The module path is `redactproxy` (`go.mod:1`), so `go install github.com/...` can't work either.
- `make`, `git`.
- OpenCode on the host at exactly 2.2.7 (`README.md:33`). `opencode.ai` installs the newest; its docs give no pinned-version command (https://opencode.ai/docs/). Nothing in this repo says how to get 2.2.7 (`npm install -g @opencode/cli@2.2.7` would be the npm way).
- About 2.5 GB of disk for images, 5.7 GB with the claude image, plus one sandbox image per project.
- A model key in the environment of the launching shell.
- Free port 7100.
- A workspace that is not a linked git worktree (`internal/launch/launch.go:710`).

There is no release, no tag, no CI, no Homebrew formula, no install script and no published image (`git tag` is empty, no `.github/`). `bin/` is in `.gitignore`.

### Decisions the newcomer must make

1. Which of three ways in.
2. Which agent: OpenCode, or Claude Code through an editor.
3. Which key variable; API key or subscription token.
4. This-shell PATH or a symlink.
5. Yes or no to giving the sandbox copies of their home's credential files, on the first launch, before they have seen the product work.
6. Which model and provider in the TUI.
7. Later: `allow` for each blocked host, `approve` or `deny`, whether a hidden value is a false positive (`fp`).

### Words on screen a newcomer doesn't know

From the README, the help text and the launcher's output: stand-in, marker, sandbox, proxy, console, TUI, projection, policy, policy file, gateway, allow list, passthrough, uninspected, registries, data_hosts, scrubbed, declared secrets, store, store key, CA, self-test, vendor face, UI face, ACP, bridge, state directory, compose file, `fp`.

Examples:

- `redactproxy help`: "launch  start the sandbox for the project in this directory, and stay as its console" and "acp  what an editor starts as its agent: the link to the project's running sandbox" (`cmd/redactproxy/main.go:69-82`).
- `launch -h`, `-policy-file`: "the gateway policy (JSON): mode, allow, passthrough, uninspected, registries, data_hosts" (`cmd/redactproxy/launch.go:29`). 22 flags in one flat list.
- The first-run question: "The sandbox would get scrubbed copies (secrets as markers, which the proxy puts back only toward the hosts a file names), and this project's policy would allow the hosts they name" (`internal/launch/saved.go:176-177`).
- The self-test prints one line per check: `dns-synthetic ok`, `dns-direct-udp ok`, `docker-dns ok`, `ip-literal ok`, `anthropic-direct ok`, `udp ok` (`internal/selftest/selftest.go:107-125`, printed at `internal/launch/launch.go:376`).
- The ready line: "open the TUI in another terminal" then "This terminal is the proxy's console; commands: list, approve N, deny N, show N, fp N, allow HOST[:PORT], resume" (`internal/launch/agent.go:55`, `cmd/redactproxy/launch.go:116`, `internal/launch/launch.go:509`).
- The name itself has three spellings: "redaction proxy", `redactproxy`, `redaction-proxy`.

### Where a newcomer gets stuck

Ordered by how early they hit it.

1. **No clone step, no artifact.** `make images build` in an empty directory fails with make's own error. `README.md:33-41`.
2. **Go version.** A machine with Go 1.22 either downloads a toolchain silently or fails, depending on `GOTOOLCHAIN`. The README gives no check command; the agent guide does (`docs/install-with-an-agent.md:21-34`).
3. **Docker not running or not there.** `launch` fails at its first Docker call with `launch: docker compose: ...` and Docker's text (`internal/launch/launch.go:160`), wrapped as `{"time":...,"level":"ERROR","msg":"redactproxy failed","err":"..."}` (`cmd/redactproxy/main.go:55,61`).
4. **Images missing.** There is no check before the build. `launch` scans the workspace, asks the credential question, then fails at `docker build -q` (`internal/launch/sandbox.go:158-159`) with Docker's "pull access denied" inside the same JSON line. The fix ("run `make images` again") is only in the agent guide (`docs/install-with-an-agent.md:132`).
5. **The first sandbox build is silent.** `building redactproxy-sandbox-…` and then nothing, because of `-q` (`internal/launch/launch.go:244`, `sandbox.go:158`).
6. **A mistyped or guessed command gives a proxy error.** Measured with the built binary: `redactproxy version`, `redactproxy doctor`, `redactproxy lanch` all print `{"level":"ERROR","msg":"redactproxy failed","err":"-store-key-file is required"}`; `redactproxy --version` prints `"flag provided but not defined: -version"`. Unknown words fall through to the proxy's own flag parser (`cmd/redactproxy/main.go:114-151`). There is no `version` command.
7. **The help's own first-use line is incomplete.** `First use: "make images", then "redactproxy launch"` (`cmd/redactproxy/main.go:80`): no `build`, and a person holding only the binary has no Makefile.
8. **No key, no stop.** For OpenCode a missing key is a warning only (`internal/launch/launch.go:265`); the sandbox starts and the TUI opens with no usable model. For Claude Code it stops (`launch.go:183`). The key also has to be exported again in each new shell; nothing stores it.
9. **OpenCode version.** A fresh install is not 2.2.7. The warning is one 300-character line that names "403 in the proxy's log" and suggests building a base image (`internal/launch/launch.go:419-420`). It gives no install command. If OpenCode is not installed at all, nothing is said, and the printed TUI command fails with "command not found".
10. **The credential question on the first run.** Seven or more lines, default no. A newcomer can't judge it. (Also item 9 of `demo/ux-review/REPORT.md`.)
11. **The second terminal.** The command is long, holds a path into `~/.redactproxy`, and must be run in the project directory. Closing the first terminal by accident is the next trap: only Ctrl-C and SIGTERM stop the sandbox (`cmd/redactproxy/launch.go:96`), so a closed window leaves the containers up (read from the code, not tried), and the next launch says `already running; stop it with: docker compose -p <project> down` (`internal/launch/launch.go:162`).
12. **Port 7100 taken** (a second project): a raw compose error. The hint is only in the agent guide (`docs/install-with-an-agent.md:133`).
13. **github.com is blocked.** The agent's first `git clone` or `curl` fails. The console line does say what to type (`README.md:63`), but only in terminal 1, which the user is not looking at. On macOS there is a desktop notification (`cmd/redactproxy/launch.go:158-161`).
14. **Database.** A policy file with the host in two lists, before the first login (`README.md:69-70`, `docs/opencode.md`, 864 lines).
15. **Tools the sandbox lacks.** No Go, Java, Rust or .NET in the base image (`deploy/opencode.Dockerfile:77-79`). The way to add them is a flag and a Dockerfile fragment (`docs/opencode.md:73-77`).
16. **Claude Code users.** The README's headline path is OpenCode. A Claude Code user must learn ACP, install Zed, build a second 3.2 GB image and edit `settings.json`, on a path marked untested (`docs/acp.md:8-10`).

### What is already good and should stay

Flagless `launch`; the key made and kept in the keychain without a question (`internal/launch/keystore.go:162-185`); saved settings per project; the default policy of public registries (`deploy/default-policy.json`); `allow HOST` on the console; plain-word `acp` errors; the "What it doesn't do" section of the README; the agent setup guide's rules about secrets.

## 2. How comparable tools get from zero to working

| Tool | Install | First session | What it asks the user | Source |
|---|---|---|---|---|
| nono (sandbox for agents, kernel-level) | `brew install nono` or `curl -fsSL https://nono.sh/install.sh \| sh`. One binary, no root. | `nono pull nolabs-ai/pi` then `nono run --profile nolabs-ai/pi -- pi`. One terminal: the tool wraps the agent. | Pick a profile from a registry. Credentials go in by proxy injection ("phantom tokens"). | https://raw.githubusercontent.com/nolabs-ai/nono/main/README.md , https://formulae.brew.sh/formula/nono |
| Docker Sandboxes (`sbx`) | `brew install docker/tap/sbx`, `winget install -h Docker.sbx`, or `curl -fsSL https://get.docker.com \| sudo SBX=1 sh`. No Docker Desktop needed. | `sbx login`, `sbx secret set anthropic`, `sbx run --name my-sandbox claude`. | One first-run prompt: a network policy preset, with "Balanced" recommended. Later `sbx policy allow network registry.npmjs.org`. The docs say the first run is slower "while the CLI downloads the agent image". The key is stored once with `secret set`, and the agent sees a placeholder. | https://docs.docker.com/ai/sandboxes/get-started/ , https://docs.docker.com/sandboxes-cli/install/ , https://docs.docker.com/ai/sandboxes/security/credentials.md |
| Infisical Agent Vault (credential proxy) | `curl ... https://get.agent-vault.dev \| sh` or a Docker image `infisical/agent-vault`. Release archives can be checked with `gh attestation verify`. | `agent-vault server -d`, then `agent-vault run -- claude`. | Much more: a master password, a web UI, a vault, credentials, service rules, an agent token. By default hosts that match no rule are forwarded. | https://raw.githubusercontent.com/Infisical/agent-vault/main/README.md , https://infisical.com/docs/documentation/platform/agent-vault/overview |
| agent-sandbox (`agentbox`, Docker plus a proxy, closest in shape to this project) | `curl -fsSL https://github.com/mattolson/agent-sandbox/releases/latest/download/install.sh \| sh`, with `--version` and `--install-dir`. | `agentbox init` (an interactive prompt: project name, agent, mode, editor; it writes the compose and policy files), then `agentbox exec`. | Agent and mode in the wizard. Policy is edited in a YAML file and reloads while running. Secrets are files on the host that the proxy injects. | https://github.com/mattolson/agent-sandbox |
| Anthropic sandbox-runtime | `npm install -g @anthropic-ai/sandbox-runtime` | wraps a command | a settings file | (search result; https://www.npmjs.com/package/@anthropic-ai/sandbox-runtime) |
| OpenCode itself | `curl -fsSL https://opencode.ai/v2/install \| bash`, `brew install anomalyco/tap/opencode-v2`, `npm install -g @opencode/cli` | `opencode` | a provider login | https://opencode.ai/docs/ |

Building blocks:

- **GoReleaser** builds the binaries for each platform, writes checksums, signs them and container images with cosign, and updates a Homebrew tap, from one config file. https://goreleaser.com/customization/docker_sign , https://goreleaser.com/blog/supply-chain-security/
- **Homebrew tap**: a GitHub repository named `homebrew-<something>`; users run `brew install user/repo/formula`. https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap
- **`doctor` commands**: read-only, never prompt, each failed check comes with its fix, JSON output for scripts and agents. Some tools split diagnosis (`doctor`) from repair (`setup`). https://vercel.com/docs/cli/doctor , https://developer.salesforce.com/docs/platform/salesforce-cli-reference/guide/cli_reference_doctor_command.html

What they have in common, and this project lacks:

1. One install command that needs no compiler.
2. One command that wraps the agent, in one terminal.
3. Heavy parts (images) fetched or built by the tool itself on the first run, with a line that says so.
4. At most one first-run question, with a recommended answer.
5. The model key given once and kept.

What this project already does better than most of them: closed network by default, no web UI or account, no manual credential setup.

## 3. Recommendations

Ranked by impact over effort. S is under a day, M is one to three days, L is more.

### 1. `launch` builds what is missing, from files inside the binary. Effort M. Security: unchanged.

- Embed `Dockerfile`'s runtime stage, `deploy/proxy-entrypoint.sh`, `deploy/opencode.Dockerfile`, `deploy/claude.Dockerfile` and `deploy/claude/package*.json` with `go:embed` (the binary already embeds two files, `internal/detect/tokens.go:31`).
- Before anything else, `launch` checks `docker image inspect` for the two images it needs. Missing: it says "First run: building the sandbox image, about 2.5 GB, several minutes" and runs the build with Docker's progress shown, not `-q`.
- The proxy image needs the Linux `redactproxy` binary. Two ways: (a) the release binary carries the Linux build for the host's architecture inside it, about 15 MB more, and the proxy image is built locally from `alpine` plus that file; (b) the proxy image is pulled from a registry (recommendation 6). (a) needs no registry and no publishing approval.
- Removes: `make`, the repository checkout, `make images`, `make image-claude`, and the "can't find an image" failure.
- Cost: the release build must cross-compile and embed (a build tag and one `go generate` step). The sandbox image is still built from the same pinned hashes, so trust is where it is today. This is option B of open decision 11 in `docs/open-decisions.md:166-175`, without the image-publishing question.

### 2. Ship a binary: GitHub release, Homebrew tap, install script. Effort M. Security: new trust in a build the user didn't make; mitigated by signing.

- `.goreleaser.yaml` and one GitHub Actions workflow on tags: darwin and linux, arm64 and amd64, `checksums.txt`, cosign keyless signature or GitHub attestation, a `homebrew-tap` repository.
- User's install becomes `brew install hamza-cskn/tap/redactproxy`, or an `install.sh` that checks the checksum before it installs into `~/.local/bin`.
- Add `redactproxy version`.
- Removes: Go, `make build`, the PATH edit.
- Cost: releases to cut and keep; a tap repository; the repository must be public for this to help strangers. Users now run a proxy they didn't compile, with their secrets behind it. Keep "build from source" in the README as the second way, and print how to verify (`gh attestation verify`, as Agent Vault does). Never tell people to pipe an unversioned script from `main`.

### 3. `redactproxy tui`: one short command for the second terminal, and no exact host version to hunt for. Effort S. Security: see the flag.

- New command: reads the project's `ui-password` itself and starts OpenCode against the right port. The ready line becomes: `In another terminal, in this folder: redactproxy tui`.
- If the host's OpenCode is not the sandbox's version, or is missing, it says the one command that fixes it (`npm install -g @opencode/cli@2.2.7`), in place of the 300-character warning at `internal/launch/launch.go:419`.
- Optional, behind a yes: run the pinned version through `npx -y @opencode/cli@2.2.7`. **Flag:** that runs a package from npm on the host with only npm's own integrity check; the sandbox's copy is hash-pinned (`deploy/opencode.Dockerfile:17-22`). Ask first; don't do it silently.
- Later, not now: a single-terminal mode where `launch` runs the TUI itself. **Flag:** alarms and approvals would then have nowhere to show but desktop notifications, so the user could miss them. Keep two terminals until approvals have another visible place.
- Also handle SIGHUP like Ctrl-C (`cmd/redactproxy/launch.go:96`), so a closed window stops the sandbox.

### 4. Preflight, `doctor`, and errors in plain words. Effort S. Security: none.

- `redactproxy doctor` and the same checks at the start of `launch`, each with one fix line: Docker installed and answering; `docker compose`; rootless Docker or Podman (say it is unsupported); the images; OpenCode's version; a model key; port 7100 free (offer the next free port); a linked worktree.
- Launcher commands print errors as plain text, not through the JSON logger (`cmd/redactproxy/main.go:55-62`); the JSON form stays for the proxy in its container.
- An unknown command prints the usage text, not `-store-key-file is required` (`cmd/redactproxy/main.go:114-151`).
- OpenCode with no key: stop and say which variable to set, as the claude agent already does (`internal/launch/launch.go:183` versus `:265`).
- Fix the help's first-use line (`cmd/redactproxy/main.go:80`).

### 5. A quieter, guided first run. Effort S. Security: none if done as below.

- Don't ask about home credential files on the first launch. Start without them, and print one line: "Found ~/.kube/config and 2 more. To let the agent use them: redactproxy launch -home-credentials". (Item 9 of the earlier review.) This is stricter than today's default, not looser.
- Self-test: one line, `checks: 14 passed`, and the full list only on a failure.
- Model key: if none is set and there is a terminal, ask once with hidden input and keep it in the keychain next to the store key (`internal/launch/keystore.go`); `redactproxy key forget` removes it. The key at rest in the login keychain is no worse than the line people put in `~/.zshrc`, but it is a new stored secret: make it a question, not a default.
- When the workspace has `go.mod`, `Cargo.toml` or `pom.xml` and the base image lacks the toolchain, say so at launch with the ready-made `-sandbox-dockerfile` lines. (Done, and more: the launch brings it, docs/opencode.md.)
- README: put the main path first; add the platform line and the clone step until recommendation 2 lands; say which path a Claude Code user should take today.

### 6. Optional, needs the owner's decision: publish the proxy image. Effort S after 2. Security: a new thing to trust.

- `ghcr.io/<owner>/redactproxy-proxy:<version>`, signed, and the launcher's default image is its own version's tag, pinned by digest.
- Saves only the local build of a 64 MB image, which recommendation 1(a) already avoids. Worth it only if 1(a) proves awkward.
- **Don't publish the sandbox base image without legal clarity:** it contains Claude Code (`deploy/opencode.Dockerfile:24-31,82`) and OpenCode, and redistribution terms are an open point (`docs/open-decisions.md:173`). Building it on the user's machine from the publishers' own downloads avoids the question.

### Things that would make onboarding easier and should not be done

- Adding `github.com` to the default allow list. It is the easiest place to send a secret to. Keep the `allow` prompt.
- Auto-approving waiting approvals, or a "yes to all" first-run mode.
- Saying yes to the home credential files by default.
- `curl | sh` from a branch without a version and a checksum, or images by a `:latest` tag without a digest or signature.
- Writing the model key into a plain file under `~/.redactproxy`.

### What it adds up to

| | Today | After 1 to 5 |
|---|---|---|
| Tools to install first | Docker, Go, make, git, OpenCode 2.2.7 | Docker, OpenCode (any install; told the exact command if the version is off) |
| Commands before the first prompt | about 8, in 2 terminals | 3, in 2 terminals |
| Decisions | about 7 | 1 (the key), plus the model in the TUI |
| Files to read | README, part of opencode.md | README's first screen |
| Security defaults | closed network, ask before credentials | the same, and credential files are opt-in |

## 4. The ideal first run

```
$ brew install hamza-cskn/tap/redactproxy
$ cd ~/code/shop
$ redactproxy launch

Checking your setup
  Docker           running (Docker Desktop 4.52)
  OpenCode         2.3.1 here, the sandbox has 2.2.7
                   fix: npm install -g @opencode/cli@2.2.7
  Model key        none found

Paste a model API key (Anthropic, OpenAI, Gemini). It is kept in your
login keychain and never shown to the agent: ********

First run: building the sandbox image. About 2.5 GB, several minutes, once.
  [3/7] kubectl 1.37.2 ... done
  ...
Found 6 secrets in .env and config/. The agent will see stand-ins for them.
Found ~/.kube/config and ~/.npmrc. Not used. To let the agent use them:
  redactproxy launch -home-credentials
Checks: 14 passed.

Ready. In another terminal, in this folder, run:

  redactproxy tui

Keep this window open. It tells you when the agent is blocked or needs a
decision. Ctrl-C stops everything.

10:42 The agent tried to reach github.com and was blocked.
      To allow it for this project, type: allow github.com
> allow github.com
github.com is allowed for this project from now on.
```

Second launch, same project: `redactproxy launch` prints the last four lines of the block above the timestamp and nothing else.

## Sources

- https://raw.githubusercontent.com/nolabs-ai/nono/main/README.md
- https://formulae.brew.sh/formula/nono
- https://docs.docker.com/ai/sandboxes/get-started/
- https://docs.docker.com/sandboxes-cli/install/
- https://docs.docker.com/ai/sandboxes/security/credentials.md
- https://raw.githubusercontent.com/Infisical/agent-vault/main/README.md
- https://infisical.com/docs/documentation/platform/agent-vault/overview
- https://github.com/mattolson/agent-sandbox
- https://opencode.ai/docs/
- https://goreleaser.com/customization/docker_sign
- https://goreleaser.com/blog/supply-chain-security/
- https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap
- https://vercel.com/docs/cli/doctor
- https://developer.salesforce.com/docs/platform/salesforce-cli-reference/guide/cli_reference_doctor_command.html
