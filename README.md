# redaction proxy

**Let your agent use secrets without ever seeing them.**

You need [Docker](https://docs.docker.com/get-started/get-docker/), running,
and a key for a model (Anthropic, OpenAI, Google, ...). On **macOS and Linux**:

```bash
curl -fsSL https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.sh | sh
cd your-project
redactproxy
```

The first line ends with all that your computer still lacks, Docker for example,
each with what to do about it. If your terminal doesn't look into the folder it
installs to, it offers the line that changes that, and writes it only if you
type `y`.

**Windows:** only inside WSL2 with Docker Desktop, and nobody has tried it yet
([how](#windows)).

Until the first release is out, the first line answers "404": [build it
yourself](#from-source) instead of that line.

## What you see then

1. **It looks at your computer.** What is missing is said at once, each with
   one line to type. (`redactproxy doctor` does only this.)
2. **It asks for the model's key,** once, if your environment has none
   (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, ...). The key isn't
   shown while you paste it. It offers to keep it in your computer's keychain
   (in WSL locked by your Windows account);
   `redactproxy key forget` takes it out again.
3. **It builds the sandbox,** the first time only: some minutes and about
   2.5 GB. It says how far it is, and goes on where it stopped if you interrupt
   it. After that a start takes about ten seconds, longer in a large project.
   If your project needs more than Node.js and Python (Go, Rust, Java, .NET,
   PHP, Ruby, another version), the first start finds that out and brings it.
4. **It asks one question,** the first time, if your project's files ask for
   something that is closed: a host that its packages come from, a settings
   file that git ignores, a database on your computer (`localhost:5432`). Each
   is a numbered line. `y` opens all, `1 3` only those, Enter nothing. The
   answer is kept, and later starts ask only about what is new.
   `redactproxy setup` shows it again and takes it back.
5. **OpenCode opens in a second window.** Work there as you always do. Where it
   can't open one, it prints the line to type in a new window yourself.

Keep the first window open: the proxy asks you there when it needs you. Ctrl-C
there stops everything.

## What it does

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

## When it needs you

Most of the time the first window is quiet. These are the moments it isn't:

| What happened | What you type |
|---|---|
| The agent wants a site that isn't allowed. At first only package registries are, and GitHub for downloads that need no login. | `allow example.com` |
| `QUESTION 0`: a secret is about to go to a host the proxy doesn't know it belongs to. | `deny 0` if you are not sure, `approve 0` if it belongs there. `yes` or Enter decides nothing |
| The app needs a database on your computer, and you didn't say yes to it at the first start. | `allow localhost:5432`, once for the project. The app then finds it at `localhost:5432` too. [More](docs/opencode.md#a-database-on-your-own-computer) |
| The proxy hid something that is no secret. | `show 4` to look at it, then `fp 4` to stop hiding it. An address or host name in a file has no number: `fp 198.19.136.180`, with what the sandbox shows in its place |

`list` shows everything that is waiting.

`redactproxy audit` shows what the proxy let through, blocked and swapped, and
what you decided; `redactproxy audit -verify` checks that nobody edited that
record. [More](docs/opencode.md#the-audit-trail).

A database on another server opens the same way, with `allow db.dev.example.com:5432`.
[More](docs/opencode.md#a-database-on-another-server).

## What it doesn't do

- **It doesn't hide your code.** The model sees your project, without the secrets.
- **It doesn't hide what is in your database.** The password stays hidden, the rows
  don't. Use a test database, never real customer data.
- **It can miss a secret** that doesn't look like one. In a setting whose name
  says format or limit, for example, it takes a word or a number for no secret,
  since your app needs it to start. `redactproxy -paranoid` hides such values
  too, and more projects won't start; type it at each start. A secret you know
  of goes in a file that you pass with `-declared-file`.
- **It doesn't let the agent's commands compute with a secret.** A stand-in is swapped
  where it leaves for the host it belongs to. What works on the value itself in the
  sandbox (hashes it, signs with it, checks its length) works on the stand-in, and the
  result is another one. We take it that this isn't done there. Tests do it at times: one
  can fail for the agent and pass for you. [More](docs/opencode.md#known-limits).
- **It doesn't stop the agent from changing your project.** Its edits and deletes
  reach your real files. Deleted ones are kept in a trash folder, but keep your
  project in git anyway.

## Without a sandbox

`redactproxy -proxied` needs no Docker: your own agent, such as Claude Code, runs on
your computer as always, and only what it sends to its model goes through the proxy. The
model sees stand-ins, and the agent gets the real values back. It protects less: the
commands that the agent runs have your real secrets and the whole network.
[More](docs/opencode.md#proxied-mode).

## Good to know

- **To stop it,** press Ctrl-C in the first window or close it. If that window
  is gone: `redactproxy stop`, in the project's folder. `redactproxy reset`
  removes the project's sandbox for good, with its sessions; it asks first.
- **If your disk is full,** what the agent writes can't reach your project. You
  are told which file it is, and again when you stop. Make room: it is written
  then, at the next start if you have stopped.
- **To open OpenCode again:** `redactproxy tui`, in the project's folder.
- **What the agent installs is its own.** Your `node_modules` and `.venv` stay
  out of the sandbox, so the agent installs them there the first time. They
  are still there at the next start.
- **Your project's languages come by themselves.** The start reads which ones
  it needs, and in which version, from its files (`go.mod`, `pom.xml`,
  `.nvmrc`, ...). One that the agent adds is there from the next start on. If
  something can't be brought, a line at the start says what and why.
- **To copy text out of OpenCode,** hold a key while you select it: fn in
  macOS's Terminal, Option in iTerm2, Shift in the terminals of Linux and
  Windows. Then copy as usual.
- **OpenCode comes along** (2.2.7): you need neither it nor Node.js on your
  computer. Your own OpenCode with its themes and keys:
  `redactproxy tui -host`.
- **Docker in rootless mode, and Podman,** don't work.

## Other ways in

### Windows

redaction proxy runs inside WSL2, the Linux that comes with Windows. In
PowerShell this says all that is missing (WSL, Docker Desktop), in the order to
do it, and once there is a Linux it installs redaction proxy in there:

```powershell
irm https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.ps1 | iex
```

Then open Ubuntu from the start menu, `cd` into your project and type
`redactproxy`. Keep the project in Ubuntu's own folders. In one of `C:\` your
changes reach the agent up to ten seconds late, and what Git for Windows checked
out shows every file as changed.

### From source

You need git, make and Go 1.26 or later.

```bash
git clone https://github.com/hamza-cskn/redaction-proxy.git
make -C redaction-proxy build
sudo mkdir -p /usr/local/bin && sudo ln -sf "$PWD/redaction-proxy/bin/redactproxy" /usr/local/bin/
```

### With your coding agent, or in an editor

- **Let your coding agent set it up:** point it at
  [docs/install-with-an-agent.md](docs/install-with-an-agent.md).
- **Claude Code from an editor such as Zed:** see [docs/acp.md](docs/acp.md).
  This path is new and not yet tried with Zed itself.

## More

- [Running it](docs/opencode.md): settings, databases, kubectl, SSH, known limits
- [Git in the sandbox](docs/git.md)
- [How the network is closed off](docs/network.md)
- [What works and what doesn't, case by case](docs/use-cases.md)
