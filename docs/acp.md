# An editor's agent in the sandbox (ACP)

An editor that speaks the [Agent Client Protocol](https://agentclientprotocol.com)
can use an agent that runs in the sandbox. The first agent is Claude Code,
through `claude-agent-acp` 0.115.1. As with OpenCode, the sandbox holds
markers only, and you see real values: here, in the editor.

**Status: tested with a scripted ACP client, and with the real Claude Code
behind it. Not yet tested with Zed** or any other editor. What an editor
does with the paths, the diffs and the missing `_meta` is still to be seen.

```
host: editor ──stdio──▶ redactproxy acp        (the editor starts it; it only carries bytes)
      redactproxy launch -agent claude         (console: alarms, approvals; Ctrl-C stops)
              │ loopback only, a password of its own
proxy ── ACP face ─────▶ sandbox: bridge ──stdio──▶ claude-agent-acp ─▶ Claude Code
  vendor face ◄── Claude Code's model calls, with the key's marker
```

## Running it

```
export CLAUDE_CODE_OAUTH_TOKEN=… # a Claude subscription token (claude setup-token), or ANTHROPIC_API_KEY
cd your-project && redactproxy launch -agent claude
```

The first start makes the images, OpenCode's and Claude Code's on top of it:
some minutes, about 5.5 GB together. Without one of the two variables the
launcher asks for a key, as it does for OpenCode.
The sandbox gets the key's marker and the vendor face's address
(`ANTHROPIC_BASE_URL`), and Claude Code runs with its updates, telemetry and
error reports off. The agent is remembered for the project like the other
flags: the next `redactproxy launch` there starts Claude Code again, and
`-agent opencode` goes back. The model is Claude Code's own choice unless
you pass one on (`ANTHROPIC_MODEL=… redactproxy launch -env ANTHROPIC_MODEL`).
Everything else of `launch` is as in
[opencode.md](opencode.md): the policy, credential files, the console.

The self-test has two more lines: `bridge-password` (the bridge in the
sandbox refuses a wrong password) and `agent-initialize` (the agent answers
an `initialize` the whole way an editor's goes; no model is called).

The launcher then prints what to give the editor. For Zed, in
`settings.json`:

```
"agent_servers": {
  "Claude Code (redaction proxy)": {
    "type": "custom",
    "command": "/path/to/redactproxy",
    "args": ["acp", "-workspace", "/path/to/your-project"]
  }
}
```

Open the project in Zed and start a thread with that agent. Keep the
launcher's terminal open: **alarms and requests for approval are shown
there, not in the editor.**

`redactproxy acp` never starts a sandbox. When the project's sandbox is not
running, was started with another agent, or does not let it in, it says why
on standard error and exits with 1; the editor shows that. Up to four
editors' connections are served at once, each with an agent process of its
own; sessions are Claude Code's, kept in the sandbox's home, and can be
loaded again after a reconnect.

## What you should know before you use it

- **Claude Code starts in its own `auto` mode.** In that mode it runs
  commands and writes files without asking you first. The proxy sets no
  mode; switch it in the editor if you want to be asked.
- **Deletions and edits reach your real files**, as with OpenCode: the
  workspace in the sandbox is a projection of your workspace, and what the
  agent writes or removes there is written or removed here.
- **A diff may differ from the disk.** The editor shows real values. When
  the agent writes a marker into a new file, the file keeps the marker
  (the proxy does not put a value where there was none), while the diff in
  the editor shows the value.

## What does not pass

- **The editor's MCP servers.** They are left out of every session (a
  notice on the console says so once): each is a command of your machine
  with its environment, or a URL with headers.
- **Pictures, sound and binary attachments.** A prompt that holds one is
  refused with an error the editor shows; they can't be redacted.
- **Logins.** `authenticate` and the like are refused and not announced:
  the key comes from the launcher's environment.
- **The agent's access to the host**: `fs/*` and `terminal/*` are refused
  and not announced. Claude Code reads, edits and runs with its own tools,
  in the sandbox.
- **`_meta`, and every method or field the proxy's table does not name.**
  A method that is in no table is refused; the console names it once, so a
  new method of ACP's is noticed.
- **ACP version 2.** The connection is lowered to version 1.
- **Paths outside the workspace.** A session's `cwd` and the files you
  attach must lie in the workspace; a file of the sandbox's outside
  `/workspace` is marked `agent:` in a diff and left out of the places the
  editor opens.

## The workspace's name

The proxy knows the workspace by the path `launch` was given. An editor may
write it otherwise: `/private/tmp/x` for `/tmp/x` on macOS, a symlinked
folder, another letter case. `redactproxy acp` asks the file system whether
a session's `cwd` is the workspace or lies in it, and writes it the
launcher's way. It does this for `cwd` only: a file you attach under the
other name is refused as "outside the workspace". If that happens, launch
with the path as the editor shows it.

## How it holds together

- **Who can connect.** `redactproxy acp` reads `acp.json` (mode 0600) in the
  project's state directory: the port and a password made for this launch,
  which is neither the console's token nor the TUI's. The proxy's route
  takes one upgraded HTTP request with that password, compared in constant
  time, from the host's loopback, and nothing that looks like a browser
  (an `Origin`, a `Sec-Fetch-Site`, another `Host` than the loopback's).
  The bridge in the sandbox has the sandbox's password, as OpenCode's
  server does; the agent's environment does not hold it.
- **When one side ends.** The editor closes or kills the command: the proxy
  closes the link to the bridge, the agent gets two seconds to end by
  itself, and then everything it started is killed. The agent ends: the
  proxy answers the editor's open requests with an error and closes, and
  the command exits with 1. The proxy stops: both links close.
- **Nothing outlives the agent.** The bridge serves each connection in a
  process of its own that orphaned descendants are given to (a Linux
  "child subreaper"), so a command Claude Code started in a session of its
  own is still found and killed. (In a trial, Claude Code outlived a killed
  adapter and called the model 44 seconds later; a process group would not
  have held it.)
- **Standard error** of the agent goes to the sandbox container's log, the
  first megabyte per connection.
