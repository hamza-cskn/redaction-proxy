# Kubernetes in the sandbox

kubectl in the agent container works against a real cluster, while the
cluster's address, its CA, the client certificate and its private key
stay out of the sandbox. The agent's kubeconfig holds markers and working
stand-ins; the proxy puts the real values back on the way to the API
server.

## Setting it up

Mount the kubeconfig as a credential file and allow the API server:

```
redactproxy launch -workspace . -policy-file policy.json \
  -mount ~/.kube/sandbox-config:/home/node/.kube/config
```

```json
{"allow": ["kubernetes.docker.internal:6443"]}
```

- The allowlist names the real host and port; the agent only ever sees
  the marker.
- The server must be reachable from the proxy container. For Docker
  Desktop's cluster that is `https://kubernetes.docker.internal:6443`, not
  the `127.0.0.1` its kubeconfig names (the API server's certificate covers
  both names). A kind cluster on `127.0.0.1:<port>` is not reachable.
- Mount a kubeconfig with only the contexts the agent should use: every
  cluster in it gets stand-ins and is usable from the sandbox.
- The mount is read-only. `kubectl config use-context` and
  `set-context` fail; use `--context` and `-n`, or copy it to a writable
  file and point `KUBECONFIG` there.

`kubectl auth whoami` in the sandbox shows the identity the cluster sees:
the real one.

## What the agent's kubeconfig holds

The pre-session scrub (`internal/scrub`) writes:

| Field | In the sandbox |
|---|---|
| `server` | `https://<marker>:6443`: a hostname or ip marker, scheme and port kept |
| `certificate-authority-data` | the proxy CA |
| `client-certificate-data`, `client-key-data` | a dummy pair, signed by the proxy CA |
| `token` | one marker for the whole token |

A program in the sandbox parses certificates and checks that the key
matches, so a marker can't stand in for them; only real objects pass.
Base64 values stay base64.

## How a request reaches the cluster

1. kubectl resolves the server's marker; the sinkhole answers with a
   synthetic address, and the gateway maps it back to the real host
   (`docs/network.md`).
2. The proxy terminates kubectl's TLS with a certificate for the marker
   name, signed by the proxy CA, which kubectl trusts through its
   kubeconfig.
3. kubectl presents the dummy client certificate. The proxy presents the
   real certificate and key in its own handshake with the API server, and
   verifies the server against the real CA.
4. A token's marker in `Authorization: Bearer` is replaced by the real
   token, as any marker in a credential header.

## Certificate stand-ins

- **A CA certificate** is replaced by the proxy CA. The proxy trusts the
  real one for its own connections only when it comes from a mounted
  credential file, and only for the launch that mounts it: a workspace
  file can come from a cloned repository, which must not add trust
  anchors.
- **A client certificate and its key, in the same file**, are replaced by
  a dummy pair (RSA-2048, signed by the proxy CA, the real certificate's
  marker as its subject). The store keeps the pair with the real one, so
  the next launch writes the same dummy.
- **The real certificate goes upstream only** to the destination of the
  connection, which the gateway allowlisted, and only when that server
  asks for a certificate from the real one's issuer. The real key signs
  inside the proxy's own handshake, which a server can't replay
  elsewhere.
- A stand-in is written where the file stays valid: base64-encoded where
  the value was base64, escaped in a JSON string, as is where the marker
  is a line of its own (a PEM file). In an indented YAML block the marker
  stays.

The code is in `internal/scrub/standin.go`, `internal/ca` (the dummy
pairs), `internal/store/standin.go` and `internal/egress/clientcert.go`.

## What the agent sees

- **Secrets.** A Secret from the API server never brings its data into
  the sandbox, however plain the value: each data value becomes base64 of
  a marker, so kubectl and other clients still decode it, and the last
  applied configuration kubectl keeps in an annotation stays JSON with
  its data and stringData redacted (`internal/egress/kubesecret.go`).
  kubectl's output of `get`, `describe`, `create` or `edit` of secrets,
  and of `helm get values|manifest|all` and `helm template`, is redacted
  under the stricter profile on its way to the model, whatever the agent
  calls its shell tool.
- **Environment values.** In a pod or deployment spec, a value whose name
  is a secret's (`DB_PASSWORD`, `API_TOKEN`) is redacted, in the API's
  JSON and in kubectl's YAML.
- **Addresses and names** in the cluster's answers (node addresses,
  `*.svc.cluster.local`) become markers like everywhere else. Short
  object names don't.
- **Protobuf.** kubectl asks for protobuf in some commands (`describe`),
  with JSON as the fallback. The proxy asks the API server for JSON, which
  it can redact.

## What was checked

- **Against a live cluster** (Docker Desktop, client certificate auth):
  `get nodes`, `get pods -A`, `auth whoami`.
- **Through the proxy in tests:** watches (`get -w`, `rollout status`,
  `wait`) and followed logs (`logs -f`), which go on as they come, each
  line redacted like a whole response (Secret structure, JSON keys) with
  headers sent at once; Secret reads, Tables carrying objects, large
  Secret lists and a Secret read and applied back; `describe`'s protobuf
  fallback; token kubeconfigs; server-side apply bodies
  (`application/apply-patch+yaml`).
- **Not yet run against a live cluster:** writes (`apply`, `create`,
  `patch`, `delete`, `scale`). They go through the same inspected path,
  request bodies included.

## Known limits

- **No exec, attach, port-forward, cp, run -it or debug.** They upgrade
  the connection to a two-way stream the proxy can't redact, and the
  proxy refuses upgrades.
- **A certificate and key in separate files** (`client-certificate:` and
  `client-key:` paths, minikube's layout) get no stand-in; they stay
  markers and kubectl can't load them.
- **A client certificate from an intermediate CA**, or a server that
  sends no list of accepted CAs, doesn't get the real certificate: the
  proxy presents it only for the issuer the server names. The
  intermediate isn't sent either.
- **Two clusters with the same CA name** (every kubeadm CA is
  `CN=kubernetes`): on the allowlist together, the issuer check can't
  tell them apart.
- **`tls-server-name`** in a kubeconfig is refused: the name kubectl
  sends must be the one it resolved.
- **A Secret's data in the sandbox is base64 of a marker**, and a marker
  inside base64 in a request is put back like one in clear, so `kubectl
  apply` of a scrubbed manifest, or `get -o yaml | apply`, stores the real
  data. A value that decodes to binary stays a marker in clear in the
  sandbox, and a typed client can't decode that key.
- **A manifest holding a value the store knows** in real form (a
  repository secret, an internal hostname) is blocked on its way to the
  cluster and queued for approval (§9).
- **A client that asks for protobuf alone** gets it, scanned only for
  known values.
- **Helm's releases** are Secrets helm must read back, so their data, the
  chart's values included, reaches the sandbox; `helm get values` and the
  like are redacted on their way to the model.
- **A Secret or SecretList over 64 MiB** is cut off rather than passed
  through unredacted; ask for it in smaller pages (`--chunk-size`).
- **Paranoid mode** doesn't bind a kubeconfig's token to the API server:
  its first use waits for approval.
- **A value keeps the type of its first registration.** A store from
  before a detection change can still hold an old classification (a
  server URL as one token marker, for example); move the project's
  `store.bin` aside to start a fresh one.

## Tests

- `internal/scrub`: kubeconfigs, stand-ins in each context, upstream
  trust.
- `internal/egress`: the real certificate presented and withheld, watches
  and followed logs, protobuf negotiation, Secret responses, token
  kubeconfigs, server-side apply bodies.
- `internal/llm`: which tool calls get the stricter profile.
