# redaction proxy

`redactproxy` runs OpenCode's server and every tool it runs in a Docker
sandbox that holds markers in place of your secrets:
passwords, keys, tokens, internal host names. The model sees the markers
too. The proxy between the sandbox and everything else puts a real value
back only where it belongs (a credential toward its own host), and tells
you when something else is tried.

## What you need

- Docker with Compose (Docker Desktop on macOS; Docker Engine on Linux).
- Go 1.26 or later, to build.
- OpenCode 2.2.7 on your machine: it is the TUI. The sandbox's image is
  pinned to that version, and the launcher warns when yours differs.
- A key of an LLM vendor in your shell's environment, such as
  `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`.

## Build

In this repository:

```
make images     # once: the proxy's image and OpenCode's (about 2.5 GB)
make build      # bin/redactproxy
```

Put the binary on your `PATH`, for example:

```
export PATH="$PWD/bin:$PATH"
redactproxy help
```

## First launch

```
cd your-project
redactproxy launch
```

It needs no flags. The first launch makes a store key and keeps it in your
keychain (or a file only you can read), asks once whether the sandbox may get scrubbed copies of the
credential files in your home (`~/.kube/config`, `~/.npmrc`, …), builds the
sandbox's image, starts both containers and runs a self-test. Then it
prints the command that opens the TUI in a second terminal, and stays in
the foreground: that terminal is the proxy's **console**. Ctrl-C there
stops the sandbox.

`redactproxy reset -workspace .` removes a project's sandbox, its volumes
and its state.

## What a marker is

In the sandbox, your `.env` reads

```
APP_PASSWORD=__redacted_password_2e90d6ff5ef797709a1d53e0cabe4797__
```

That is a marker: the value's type and an ID. The same value has the same
marker everywhere, so the agent can copy it, compare it and pass it on.
Your real files keep the real values. An address or a host name gets a
stand-in of its own shape instead (`h<hex>.redacted.test`), so tools still
parse it. In the TUI you see the real values.

## The console

It is quiet until something needs you. A line never holds a secret value.

| You type | What it does |
|---|---|
| `list` | the requests that wait for a decision, and the alarms about values, with counts |
| `approve N`, `deny N` | decide request `N`: let a marker's value go to a host it is not bound to, or not |
| `show N` | print the value that alarm `#N` is about; `show approval N` for a waiting request |
| `fp N` | the value of alarm `#N` is no secret: stop hiding it, for good |
| `allow HOST[:PORT]` | let the sandbox reach a host, now and in this project's next launches |
| `resume` | lift a freeze, where one is configured |

A host the sandbox may not reach shows up as a line with its name and the
`allow` command to type. The default policy allows the public package
registries only; `github.com` is not among them.

## More

- [docs/opencode.md](docs/opencode.md): everything about running it: flags,
  the policy file, kubectl, SSH, databases, what is detected, known limits.
- [docs/acp.md](docs/acp.md): Claude Code in the sandbox for an editor that speaks ACP (`launch -agent claude`); tested with a scripted client, not yet with Zed.
- [docs/network.md](docs/network.md): how the sandbox's traffic is routed.
- [docs/git.md](docs/git.md): git in the sandbox.
- [docs/use-cases.md](docs/use-cases.md): what works and what doesn't, case by case (Turkish).
