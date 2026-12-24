# The sandbox network

The sandbox (OpenCode's server and its tools) and the proxy are two
containers with a network namespace each. The sandbox's only network leads
to the proxy, and every packet it sends arrives there, whatever address it
dials. The proxy alone also listens on the host's loopback, for the TUI and
the console (docs/opencode.md).

```
 sandbox container                     proxy container
 cap_drop: ALL                       no capabilities once it serves
 ┌──────────────────┐   sandbox     ┌───────────────────────────┐   default
 │ routes:          │   network     │ firewall rules            │   network
 │  proxy on link   ├───────────────┤  DNS        → sinkhole    ├────────────► internet
 │  default → proxy │  (internal,   │  192.0.2.1  → vendor face │
 │ resolv.conf:     │   macvlan)    │  other TCP  → gateway     │
 │  192.0.2.1       │               │  the rest   → dropped     │
 └──────────────────┘               └───────────────────────────┘
```

The code is in `internal/firewall` (rules and routes), `internal/launch`
(`compose.go`, the layout) and `deploy/proxy-entrypoint.sh`.

## The two networks

- **`sandbox`** joins the sandbox and the proxy. It is internal: no gateway,
  no way to the host or the internet, no IPv6. The sandbox is on this network
  only.
- **`default`** is an ordinary Compose network. Only the proxy is on it, and
  the proxy's own connections leave through it.

OpenCode's TUI, which runs in a container of its own
([opencode.md](opencode.md#opencodes-window)), reaches the proxy on a third
one, `<project>-tui`: macvlan and internal like `sandbox`, with the TUIs and the
proxy on it. The proxy joins it once its rules stand, and they treat it as they
treat `default`: the UI face's port, and nothing else. The sandbox is not on it.

`sandbox` is a macvlan network, not a bridge. On an internal bridge network
the host drops packets for addresses outside the network's subnet before
they reach the proxy, so only the proxy's own address would be reachable.

## The sandbox's routes

Docker gives the sandbox one route, to the sandbox subnet. The route helper
replaces it with two:

```
<proxy's address> dev eth0 scope link
default via <proxy's address> dev eth0
```

The helper is the `routes` service of the generated Compose file: the proxy
image, in the sandbox's network namespace (`network_mode: service:sandbox`),
with `NET_ADMIN`. It finds the proxy's address through Docker's resolver,
sets the routes, reads them back and exits. The launcher runs it after
`up` and before anything runs in the sandbox container; if it fails, the
launcher stops the sandbox.

The sandbox has no capabilities, so it can't change the routes.

Before the helper has run, and again after a restart of the sandbox
container, the sandbox has Docker's one route. It then reaches the proxy's
address only, where the rules drop what was not redirected. The sandbox
fails closed.

## The reserved address

The sandbox reaches the proxy's own endpoints at `192.0.2.1`:

| Endpoint | Address | Set in the sandbox as |
|---|---|---|
| Vendor face | `192.0.2.1:8080/v/<vendor>` | each provider's `baseURL` in OpenCode's configuration |
| Git endpoint, when the workspace is a repository ([git.md](git.md)) | `192.0.2.1:8081` | the git shim's `REDACTPROXY_GIT_URL` |
| DNS sinkhole | `192.0.2.1:53` | `/etc/resolv.conf` |

The host-facing port (UI face and console) is published on
`127.0.0.1` only. A filter rule accepts it on every network of the proxy but
the sandbox's; from the sandbox it is not reachable.

No interface has this address. It is from a range reserved for
documentation (192.0.2.0/24, RFC 5737), so no real host has it either. It
exists as rules in the proxy: packets for it arrive there like all others,
and the rules hand them to the right listener. The launcher therefore
needs to know neither the proxy's address nor the subnet Docker chose.

## The proxy's rules

The image's entrypoint runs `redactproxy firewall` as root with
`NET_ADMIN`, then starts the proxy as the launcher's user with no
capabilities. The rules are in chains of their own, jumped to first.

For packets arriving from the sandbox (`nat`, `PREROUTING`):

1. DNS, UDP and TCP port 53 to any address, goes to the sinkhole.
2. TCP for `192.0.2.1` on an endpoint's port goes to that endpoint.
3. All other TCP goes to the gateway, which reads the original destination
   (`SO_ORIGINAL_DST`).

For packets addressed to the proxy (`filter`, `INPUT`): loopback, answers
to the proxy's own connections, and the connections the rules above
redirected are accepted. Everything else is dropped. So the listeners are
closed to the `default` network, and a sandbox that dials the proxy's real
address reaches the gateway like any other destination, never a listener
directly.

Nothing is forwarded (`filter`, `FORWARD`), and the Compose file sets
`net.ipv4.ip_forward=0` for the proxy, which holds even without the rules.
The sandbox's other UDP and its ICMP end here unanswered: a tool that uses
them waits for its own timeout.

IPv6: from anywhere but loopback, only answers to the proxy's own
connections and ICMPv6 are accepted.

The proxy's own connections are not redirected. The rules match what
arrives on the interface that faces the sandbox, and nothing the proxy
sends. The entrypoint finds that interface in the proxy's routes: the one
that doesn't carry the default route. Docker's interface order is not
fixed.

After installing them, `redactproxy firewall` reads the rules back with
`iptables-save` and fails unless they are in force exactly as written. The
proxy then doesn't start.

## What the sandbox keeps

The sandbox's loopback and all its ports are its own. A program in the sandbox
can listen on 8080 or 5353; the proxy's listeners are in another namespace.

## What the self-test checks at every launch

Besides the checks of §12 of the design, `docker-dns`: Docker's resolver
at `127.0.0.11` stays in the sandbox's namespace whatever `resolv.conf` says.
On an internal network it knows the sandbox's containers and asks nobody
else. If a Docker version did forward queries, they would go around the
sinkhole; the check fails then, and the launcher stops the sandbox.

## Strict mode

The sandbox holds markers only, so the gateway is strict: a destination
named in clear by a value the dictionary knows is refused with an alarm
(a value in clear in a request is turned into its marker instead; see
`docs/opencode.md`),
raw TCP and passthrough TLS go only to hosts the policy lists under
`uninspected`, and loopback, link-local (the cloud metadata endpoint) and
unspecified addresses are never dialed, whatever the policy says. A database that
is open (`docs/opencode.md`) takes its own protocol without being listed there, and
nothing else. One on the user's own computer is reached another way, below. Behind a
company's proxy, below, something else stands in for that last rule. Where the
proxy follows a registry's redirect (`docs/opencode.md`, the policy), it dials
addresses of the public internet and no others. A file that can't be redacted
comes in from an allowed host only if all its addresses are such ones.

Two entries of the policy open a host in part. The hosts in `downloads` (in the
default policy `fonts.googleapis.com`, `fonts.gstatic.com`, `fonts.bunny.net`, `cdn.jsdelivr.net`,
`api.cdnjs.com`, `cdn.sheetjs.com`, `registry.npmjs.com` and `packagist.org`) are
reached on port 443, and the inspector lets only GET and HEAD without a body
through. The other is GitHub. With `public_github` in the
policy, as in the default one, a connection to four of its hosts goes to the
proxy's inspection without an `allow` entry, over TLS on port 443 only, and of
the requests in it only downloads that need no login go on (`docs/opencode.md`,
the policy). Its other hosts, other ports and other protocols are blocked like
anything that isn't allowed.

## A database on the user's computer

`localhost` in the sandbox is the sandbox itself, and a database on the user's
computer listens on that one's loopback. Three pieces join them
(`internal/database`), with nothing published on an address that another
container or the network has:

| | Where it runs | What it does |
|---|---|---|
| the helper, `redactproxy-selftest databases` | in the sandbox | asks the proxy at `192.0.2.2:1` which ports to have, listens there on `127.0.0.1` and `::1`, and hands each connection to `192.0.2.2` at the same port |
| the gateway | in the proxy's container | takes a connection to `192.0.2.2` only at the port of a database that is open, only with the first bytes of that database's protocol, and gives it to the handler that does the login |
| the relay | in the launcher | takes the proxy's connection at `databases.sock` in the state directory, and dials the port if the user opened it, which the launcher knows by itself and never asks the proxy, on `127.0.0.1`, then `::1` |

`192.0.2.2` is a reserved address like `192.0.2.1` above, and nobody has it: the
sandbox's connections to it arrive at the gateway like all others. The helper has
a port only while the database answers. Until then the proxy tries it once a
second; one that answers it doesn't ask again. Where Docker runs in a virtual
machine the socket leads nowhere, and the proxy dials `host.docker.internal`,
which is Docker Desktop's name for the user's computer. Elsewhere the proxy never
asks for that name: the network's DNS would answer.

## Behind a company's proxy

Many a company's network has a proxy in front of the internet, and some
open every encrypted connection there and sign it again with a CA of their
own. The launcher finds both in its environment and passes them on to the
proxy's container (`internal/launch/network.go`). Nothing has to be set for
it. The sandbox gets neither; only when the network's proxy refuses it a host
does the answer say that there is one.

| | Where it is found | How the container gets it |
|---|---|---|
| the network's proxy | `HTTPS_PROXY` and `NO_PROXY`, or the same in small letters | a Compose secret: a password may be in it |
| one that listens on this computer's loopback | there too | through `network.sock` in the state directory, which the launcher hands on to it for as long as it runs; where Docker is in a virtual machine, as `host.docker.internal` |
| the network's CAs | the files that `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE` and `REQUESTS_CA_BUNDLE` name; the CAs added to a Linux system's own; the one this computer accepts for the model's host | `network-ca.pem` in the state directory: the certificates, nothing else of those files |

Through the network's proxy goes what the gateway verifies: requests to the
model, the sandbox's HTTPS and WebSockets, git over HTTPS. The names are
looked up by that proxy, so the gateway can't tell to which address a name
leads, and its rule about addresses it never dials (Strict mode, above)
can't hold for a name. The certificate takes its place. Wherever a name is
pointed to, the server there has to prove that it is the host the policy
allows, before a byte of the request is sent. A cloud's metadata endpoint,
a service on somebody's loopback or the Docker host can't. An address
written out is judged as ever, and so is a host in `NO_PROXY`. A registry's
redirect to a name that this computer's own resolver knows is judged by the
address it has there too.

HTTP in clear, raw TCP (databases, SSH) and TLS that is passed through have
no such proof. They go straight to an address the gateway has looked up and
judged, and fail in a network that lets nothing out that way.

Before it starts the containers, the launcher connects to the model's host
itself, without a request, and says what is in the way: a proxy that wants a
password or isn't there, a certificate this computer doesn't know. What the
network's proxy refuses the sandbox later is shown on the console.

Two things are the network's to answer for. One that opens the connections
has to verify the real servers itself. And its CA counts for every host, the
model's included, as it does for the other programs of this computer.

The images are made through the same proxy: each step that downloads knows it
(build arguments that Docker keeps out of the image and its history) and trusts
the network's CAs (a mount, so no image does). `HTTP_PROXY` counts there too,
since Debian's packages come over HTTP. What the images begin with, Docker
fetches by itself, with the proxy of its own settings. A network that allows
hosts one by one has to allow these: Docker Hub (`registry-1.docker.io`,
`auth.docker.io` and where they send the download), `deb.debian.org`,
`dl-cdn.alpinelinux.org`, `registry.npmjs.org`, `nodejs.org`, `dl.k8s.io`,
`get.helm.sh`, `github.com` and where it sends the download,
`files.pythonhosted.org`, `awscli.amazonaws.com`; for Claude Code in an editor
also `tuf-repo-cdn.sigstore.dev`.

## Known limits

- **macvlan must be available.** Docker Desktop has it. Rootless Docker
  does not support macvlan networks, and a Linux host needs the `macvlan`
  kernel module.
- **A launcher running as root keeps capabilities in the proxy.** Leaving
  root is what drops them. `redactproxy launch` runs as the user on macOS.
- **Tested on native Linux** (Docker 29.6) with `make e2e`; the earlier
  Claude Code layout was tested on Docker Desktop for macOS.

## Tests

- `make test-linux`: the rules and the routes in real network namespaces
  (`internal/firewall/netns_linux_test.go`).
- `make e2e`: the launcher, both containers and the helper; the `network`
  and `no privileges` cases.
