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
  or `fp`.

## 1. Check what is needed

```bash
docker info --format '{{.ServerVersion}}'
docker compose version
go version
opencode --version
```

- **Docker** must answer. If it doesn't, Docker isn't running: ask the user
  to start Docker Desktop, or the Docker service on Linux.
- **Go** must be 1.26 or later.
- **OpenCode** must be 2.2.7. If it is missing or another version, tell the
  user. The sandbox runs 2.2.7, and another version on the host gets
  refused requests. The user may skip OpenCode if they want Claude Code
  from an editor instead (step 5).

## 2. Build

In the root of this repository:

```bash
make images build
```

It downloads and builds about 2.5 GB and takes several minutes. Run it in the
background if you can, and tell the user it is running.

**Check:** `bin/redactproxy help` prints the usage and exits with 0.

## 3. Put it on the PATH

Ask the user before you touch their shell profile. Either of these works:

```bash
export PATH="$PWD/bin:$PATH"                          # this shell only
ln -s "$PWD/bin/redactproxy" /usr/local/bin/redactproxy  # for good
```

**Check:** `command -v redactproxy` prints a path.

## 4. Check the model key, without reading it

The user needs an API key for a model in the environment of the terminal
where they will start the proxy. Check only whether one is set:

```bash
for v in ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN OPENAI_API_KEY GEMINI_API_KEY; do
  [ -n "$(printenv $v)" ] && echo "$v is set"
done
```

If none is set, tell the user to export one in their own terminal. Your
shell's environment may differ from theirs, so a missing key here is no
proof. Just mention it.

## 5. Optional: Claude Code from an editor

Only if the user wants Claude Code in an editor that speaks ACP, such as Zed,
instead of OpenCode:

```bash
make image-claude
```

This builds another 3.2 GB. The rest is in [acp.md](acp.md).

## 6. Optional: see what it will hide

In the user's project, this counts the secrets the proxy would find. It never
prints them:

```bash
redactproxy discover -workspace /path/to/their/project
```

Tell the user the count. If they expect secrets the proxy doesn't find, point
them to `-declared-file` in [opencode.md](opencode.md).

If the project uses a database, the database needs a policy file before the
first login. Tell the user which section of [opencode.md](opencode.md)
applies (Postgres, MySQL or Redis). Write the file only if they ask you to.

## 7. Hand over

**Don't run `redactproxy launch` yourself.** It stays in the foreground as the
proxy's console. On the first run it also asks the user a question about
their credential files, and only the user should answer it.

Give the user these commands to run in their own terminals.

**Terminal 1, in their project:**

```bash
redactproxy launch
```

Add `-agent claude` for the editor path.

**Terminal 2, for OpenCode:** the exact command that `launch` prints at the
end. It starts with `OPENCODE_PASSWORD=`.

Then tell them three things:

- **Keep terminal 1 open.** It is where the proxy asks for decisions.
- **A blocked site** shows up there with the `allow` command to type.
- **Ctrl-C there stops everything.** `redactproxy reset -workspace .` removes
  the project's sandbox and its state.

## When something goes wrong

| What you see | What to do |
|---|---|
| `launch` can't find an image | Step 2 didn't finish: run `make images` again. |
| Port 7100 is in use | Tell the user to pass `-port` with a free port. |
| A warning about OpenCode's version | Step 1: OpenCode on the host must be 2.2.7. |
| `self-test failed` | Send the user the failing check's line. Don't change the policy to make it pass. |
