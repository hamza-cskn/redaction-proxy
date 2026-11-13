# OpenCode in the sandbox

OpenCode's server and every tool it runs live in a sandbox that holds
markers only, never real values. The stock OpenCode TUI runs on the host and
shows real values. The proxy is the only part that holds both: it sits
between the TUI and the server, between the sandbox and the LLM vendors, and
between the sandbox and everything else.

```
host: you ── opencode --server http://127.0.0.1:7100 (stock TUI)
      redactproxy launch            (console: alarms, approvals; Ctrl-C stops)
              │ loopback only
proxy ── UI face ───────────────► sandbox: opencode serve (OpenCode 2.2.7)
  real workspace  ⇄  projection volume (markers only) = /workspace
  vendor face  ◄── the sandbox's LLM traffic
  gateway, DNS ◄── everything else the sandbox dials
```

## Running it

```
make images                      # the proxy and OpenCode's pinned image
export REDACTPROXY_STORE_KEY=…   # 64 hex characters (openssl rand -hex 32); keep them
export ANTHROPIC_API_KEY=…       # and/or OPENAI_API_KEY, GEMINI_API_KEY, DEEPSEEK_API_KEY,
                                 # XAI_API_KEY, OPENROUTER_API_KEY
redactproxy launch -workspace . -policy-file policy.json
```

The launcher prints the TUI command for a second terminal and then stays in
the foreground as the console: alarms and notices appear there, never in the
TUI. You type `list`, `approve N`, `deny N`, `fp MARKER-ID` (a value you
typed that is no secret) or `resume` there; Ctrl-C stops the sandbox. Keys come from the environment only; nothing is written to
disk. With a different store key the store can't be opened:
`redactproxy reset -workspace .` removes the sandbox, its volumes and its
state.

`policy.json` lists the hosts the sandbox may reach (`allow`), and those it
may reach uninspected (`uninspected`: raw TCP, passthrough TLS, binary
responses), e.g. `{"allow": ["registry.npmjs.org", "api.github.com"]}`.

## The faces

- **Filesystem** (`internal/fsproj`). The sandbox sees a projection of the
  workspace, never a bind mount.
  - **Going in:** files and names are redacted. The real `.git`, ignored
    paths (except secret files), archives, SQLite and binaries that hold a
    known value stay out.
  - **Coming back:** a changed file returns by a line merge. Untouched lines
    are copied from the real file byte for byte. Written lines holding a
    known value in clear are refused, with an alarm. A marker in them
    becomes its value only in a file that holds that value; a credential's
    marker written elsewhere stays a marker.
  - **Deletes and conflicts:** deletes go to `state/trash`; on a conflict
    the real side wins.
  - **Git:** the sandbox has a repository of its own, a snapshot. You commit
    and push on the host.
- **Vendor face** (`internal/vendor`). OpenCode's providers point at it. The
  key's marker, in the auth header only, becomes the real key, toward that
  vendor only. A known value anywhere else in the request blocks it with an
  alarm. Responses pass through untouched.
- **UI face** (`internal/uiface`).
  - **Downstream (to the TUI):** markers become values for display, even
    split across streamed deltas. Inside a URL whose host isn't bound to
    the value, a marker stays a marker. `tui.*` events are dropped.
  - **Upstream (to the sandbox):** what the TUI sends back goes through the
    echo table; what you type is redacted. A key you give `/connect` becomes
    a marker bound to its vendor.
  - **Refused:** WebSockets (the TUI's terminal pane), pairing, OAuth
    logins and binary attachments. Every route and event of the pinned
    server is classified, and an unknown one is refused.
- **Gateway** (`internal/gateway`, `internal/egress`, `internal/sinkhole`).
  - **Markers:** a marker resolves only where its value is bound. A
    credential that came with its destination (URL userinfo, kubeconfig,
    `.netrc`, `.npmrc`, docker config) is bound to it; anything else waits
    for your approval on the console.
  - **Values in clear:** a known value in clear in a request, a DNS name or
    a destination is refused with an alarm.
  - **Responses:** they are redacted after decoding.
  - **Never dialed:** loopback, link-local (the metadata endpoint), the
    proxy's own addresses and its default gateway (the Docker host).
- **Alarms** (`internal/alarm`). Three alarms in ten minutes freeze the
  session: the vendor face and the UI face, reads and the event stream
  included, until you `resume` or stop.

## The acceptance tests (brief §9)

`make e2e` runs them against a sandbox with planted secrets, a fake vendor
and two fake services; the unit tests cover the same rules in isolation.

| # | Test | Where |
|---|---|---|
| 1 | transformed markers resolve to nothing | e2e "a scripted coding session", vendor `TestTransformedMarkersPass`, fsproj `TestClearValueWriteBlocked` |
| 2 | guess-and-check alarms on every path | e2e vendor, file, DNS, destination; egress `TestStrictClearValueAlarms`; uiface `TestControlEventsDroppedAndClearValuesBlanked` |
| 3 | A's marker isn't resolved toward B | e2e "a marker resolves only toward its service", egress `TestStrictMarkerOnlyWhereBound` |
| 4 | a credential's marker stays a marker in a tracked file | e2e, fsproj `TestCredentialMarkerStaysInOtherFile` |
| 5 | a marker in a URL to an unbound host is shown unresolved | uiface `TestURLHolderRule` |
| 6 | split markers; an overlapping pair round-trips | uiface `TestSplitMarkerInStream`, `TestOverlappingPairRoundTrip` |
| 7 | with the proxy stopped the sandbox reaches and reads nothing real | e2e "proxy stopped", "no host path in the sandbox" |
| 8 | an ordinary session works; the vendor capture holds no planted value | e2e "a scripted coding session" (OpenCode's read, shell and fetch tools, the fetch over HTTPS to a service with a private CA), "the stock TUI works through the UI face"; a session with a real vendor key is manual |

## Known limits

- **Low-entropy values** can be guessed. Each guess that hits raises an
  alarm (brief §7).
- **What the dictionary doesn't know crosses.** A secret no detector
  recognises, typed by you or present in a file, reaches the sandbox and the
  vendor.
- **No credential brokers.** SSH keys, AWS SigV4, SCRAM, JWT signing and
  TLS client certificates don't work. There are no request policies for
  Kubernetes or SQL, no MCP adapters, and no vendor OAuth or token refresh:
  vendors work with API keys only.
- **Providers:** only vendors with a key at launch are configured. A key
  given in the TUI works for those vendors.
- **The TUI's terminal pane** doesn't work: WebSockets are refused.
- **Values in header names** are matched as sent, but HTTP changes their
  case. A secret-shaped header name is refused, but a short value hidden in
  one may pass.
- **Real-world hashes** (ETags, image digests) reach the sandbox unmapped.
  Git object IDs don't: the sandbox's repository is its own.
- **Programs that parse a value** (an IP, a hostname) may break on a
  marker; the markers are not format-preserving.
- **The word "password" as a URL's password** is still taken as a secret,
  so it is redacted elsewhere too; `fp` lifts it. A password equal to its
  user (`postgres:postgres`) is not taken.
- **Sync** follows inotify on Linux; on Docker Desktop for macOS changes on
  the host side may only be seen by the ten-second poll.
- **The projection is rebuilt at every launch.** The sandbox's ignored
  paths (`node_modules`, build output) don't survive a restart.
