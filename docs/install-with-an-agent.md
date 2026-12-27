# Setting up redaction proxy: instructions for a coding agent

You are a coding agent, and a user asked you to set up redaction proxy for
them. Follow these steps in order. Run the check at the end of each step and
don't go on until it passes. If a step fails and the fix isn't obvious, stop
and tell the user what you saw.

redaction proxy exists to keep secrets away from agents like you. So for the
whole setup:

- **Don't read secret files.** That means `.env` files, `~/.aws`, `~/.kube`,
  `~/.redactproxy` and the keychain. Don't print environment variables either.
- **Don't take keys in chat.** If a key is missing, tell the user to set it in
  their own shell. Never ask them to paste it to you.
- **Don't decide for the user.** Ask before you edit their shell profile or
  write a policy file. On the proxy's console, never type `approve`, `allow`
  or `fp`, and never answer the question that a start asks ("Open them?"):
  that answer is the user's. You may write what the project needs into
  `redactproxy.json`; the user is asked about it at the next start.

## 1. Check what is needed

```bash
docker info --format '{{.ServerVersion}}'
```

**Docker** must answer. If it doesn't, it isn't running: ask the user to start
Docker Desktop, or the Docker service on Linux. Nothing else is needed: the
sandbox and OpenCode come with redaction proxy.

## 2. Install

```bash
curl -fsSL https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.sh | sh
```

It puts one program into a folder of the user's, without root, after comparing
it with the checksum the script holds. If that folder isn't on the PATH, it says
what to add, and in a terminal it asks whether to add it: that answer is the
user's. Ask them before you touch their shell profile. It ends with what this
computer still lacks, as step 3 does for the project.

If the address answers 404, there is no release yet. Then build it in the root
of this repository, with Go 1.26 or later:

```bash
make build
export PATH="$PWD/bin:$PATH"                             # this shell only
ln -s "$PWD/bin/redactproxy" /usr/local/bin/redactproxy  # or for good
```

**Check:** `redactproxy version` prints a version.

## 3. Look at the computer

In the user's project:

```bash
redactproxy doctor
```

It changes nothing. Each problem has a line with `fix:`. Show the user those
lines; don't run one with `sudo` yourself.

**Check:** only `model key` may be left. Your shell's environment may differ
from the user's, and if theirs has no key either, redaction proxy asks them for
it. Don't look for the key yourself.

## 4. Optional: Claude Code from an editor

Only if the user wants Claude Code in an editor that speaks ACP, such as Zed,
instead of OpenCode: the first start with `-agent claude` builds another 3 GB.
How it is set up is in [acp.md](acp.md).

## 5. Optional: see what it will hide

In the user's project, this counts the secrets the proxy would find. It never
prints them:

```bash
redactproxy discover -workspace /path/to/their/project
```

Tell the user the count. If they expect secrets the proxy doesn't find, point
them to `-declared-file` in [opencode.md](opencode.md).

The first start asks one question about what the project's files ask for: hosts that
packages come from, settings files that git ignores, PostgreSQL, MySQL or Redis on the
user's computer. `redactproxy setup -show` prints it without asking; you may run that and
explain the lines. Later the user opens a database with a command, for example
`allow localhost:5432`, or runs `redactproxy setup`. Tell them to open a development or test database only,
never one that holds real customer data. More is in [opencode.md](opencode.md), "A
database on your own computer".

## 6. Hand over

**Don't start the sandbox yourself.** It stays in the foreground as the
proxy's console, and what it asks is the user's to answer: the model's key,
whether a folder that is hardly a project is taken, whether the sandbox gets
the user's home credential files (`-home-credentials`).

Give the user these commands to run in their own terminal:

```bash
cd /path/to/their/project
redactproxy
```

For the editor path the second line is `redactproxy launch -agent claude`.

Then tell them four things:

- **The first start takes some minutes:** it builds the sandbox, about 2.5 GB.
- **OpenCode opens in a second window.** Where it can't, the first one prints
  the command to type.
- **Keep the first window open.** It is where the proxy asks for decisions. A
  blocked site shows up there with the `allow` command to type.
- **Ctrl-C there stops everything.** `redactproxy reset`, in the project's
  folder, removes the project's sandbox and its state.

## When something goes wrong

Each failure comes with its cause and a line with `fix:`, and names the file
with everything Docker and the proxy said. Beyond that:

| What you see | What to do |
|---|---|
| `make build` stops at the Go version | It must be 1.26 or later. |
| `self-test failed` | Send the user the failing check's line. Don't change the policy to make it pass. |
