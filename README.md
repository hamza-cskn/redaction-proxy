# redaction proxy

**Let your agent use secrets without ever seeing them.**

A coding agent reads your project to work on it. Your `.env` is in there, and
whatever the agent reads goes to the model's vendor. You could hide the file,
but then the app doesn't start, the tests can't log in, and the agent is stuck.

redaction proxy gives the agent a stand-in for each secret, and the stand-in
works:

| In your `.env` | What the agent and the model see |
|---|---|
| `DB_URL=postgres://app:kX9v2Lq7@db.example.com/shop` | `DB_URL=postgres://app:__redacted_password_2e90…__@db.example.com/shop` |

The agent runs your app with that line, and the app logs in. On the way out,
the proxy swaps the stand-in for the real password, but only toward the
database it belongs to. Send it anywhere else, and the password isn't in it.

You still see the real values on your screen, and your files keep them.

## Quick start

Two other ways in:

- **Let your coding agent do it:** point it at
  [docs/install-with-an-agent.md](docs/install-with-an-agent.md).
- **Claude Code from an editor such as Zed:** see [docs/acp.md](docs/acp.md).
  This path is new and not yet tried with Zed itself.

Otherwise:

It runs on macOS with Docker Desktop, or on Linux with Docker (not rootless,
not Podman). You need Docker, Go 1.26 or later, make, git,
[OpenCode](https://opencode.ai) 2.2.7 (`npm install -g @opencode/cli@2.2.7`),
and an API key for a model.

**1. Build it, once.** The images are about 2.5 GB.

```bash
git clone https://github.com/hamza-cskn/redaction-proxy.git
cd redaction-proxy
make images build
export PATH="$PWD/bin:$PATH"   # this shell only; for all: ln -s "$PWD/bin/redactproxy" /usr/local/bin/
```

**2. Start it in your project.**

```bash
export ANTHROPIC_API_KEY=...    # or OPENAI_API_KEY, GEMINI_API_KEY, ...
cd your-project
redactproxy launch
```

**3. Open OpenCode in a second terminal,** in the same project. From there, work
as you always do.

```bash
redactproxy tui
```

Keep the first terminal open: it is where the proxy talks to you. Ctrl-C there
stops everything.

When something fails, `redactproxy doctor` says what is missing and how to fix it.

## When it needs you

Most of the time the first terminal is quiet. These are the moments it isn't:

| What happened | What you type |
|---|---|
| The agent wants a site that isn't allowed. Only package registries are at first, so `github.com` is blocked too. | `allow github.com` |
| A secret is about to go to a host the proxy doesn't know it belongs to. | `approve 0` or `deny 0` |
| The proxy hid something that is no secret. | `show 4` to look at it, then `fp 4` to stop hiding it. An address or host name in a file has no number: `fp 198.19.136.180`, with what the sandbox shows in its place |

`list` shows everything that is waiting.

`redactproxy audit` shows what the proxy let through, blocked and swapped, and
what you decided; `redactproxy audit -verify` checks that nobody edited that
record. [More](docs/opencode.md#the-audit-trail).

A database needs one step before the first login: its address goes into a
policy file. [How to do that](docs/opencode.md#an-applications-postgres-connection).

## What it doesn't do

- **It doesn't hide your code.** The model sees your project, without the secrets.
- **It doesn't hide what is in your database.** The password stays hidden, the rows
  don't. Use a test database, never real customer data.
- **It can miss a secret** that doesn't look like one. List those in a file and
  pass it with `-declared-file`.
- **It doesn't stop the agent from changing your project.** Its edits and deletes
  reach your real files. Deleted ones are kept in a trash folder, but keep your
  project in git anyway.

## More

- [Running it](docs/opencode.md): settings, databases, kubectl, SSH, known limits
- [Git in the sandbox](docs/git.md)
- [How the network is closed off](docs/network.md)
- [What works and what doesn't, case by case](docs/use-cases.md) (Turkish)
