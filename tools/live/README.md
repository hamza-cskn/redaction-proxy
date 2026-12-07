# Live harnesses

End-to-end checks against the real launcher (`redactproxy launch`), the proxy
image built from this repo's Dockerfile and fake upstreams, with the real
client tools in the sandbox. They need Docker, Go, Python 3 and openssl on the
host, and they are not part of `make test`.

Each run generates its own fake secrets, certificates and keys in a temporary
directory, starts everything under the name prefix `rplive-` (the launcher
names its Compose project `rp-rplive-...`), asserts, and removes it all. The
fake upstreams sit on the Compose network under their host names, so nothing
reaches the internet at run time. The checks print `PASS` or `FAIL`;
`KNOWN GAP` is a behavior that is not supported yet and does not fail a run.
`make live-clean` removes the images the runs leave behind (`rplive-*`).

- `make live-k8s`: kubectl against a fake Kubernetes API. The kubeconfig token is a
  marker in the sandbox; apply, scale, set image, delete, Secret manifests
  (refused until approved), a chart repository with basic auth, `kubectl create secret` with a marker, a workspace certificate and key as stand-ins (openssl, `kubectl create secret tls`),
  `kubectl logs -f` line by line, `kubectl exec` over WebSocket, `kubectl cp` (refused, then from a host the policy lets go uninspected), node addresses as stand-ins that parse and connect, and helm:
  `helm upgrade --install` of a small chart with a marker in its values, then `helm get values`, `get manifest`, `history` and a second upgrade,
  and a release installed outside the sandbox read with markers for its real values, then upgraded and rolled back
  from the sandbox: every revision record the cluster holds keeps the real values. kubectl and helm are copied
  from the image `KUBECTL_IMAGE` (default `redactproxy-opencode-base:2.2.7`, which
  `make images` builds from `deploy/opencode.Dockerfile`).
- `make live-pkg`: npm publish, pip, Gradle and Maven against fake registries. Tokens
  and passwords reach only their own hosts; Gradle and Maven need a console approval.
  Sandbox base from `gradle`, `python`, `node` and `maven` official images.
- `make live-misc`: a GitHub token in a mounted `hosts.yml`, Azure client credentials
  and issued tokens, an AKS kubeconfig that comes in base64 and that kubectl then uses, a Terraform HTTP backend, webhooks, a WebSocket echo with a bearer token, SSH through a
  bastion, and `curl --cert --key` with a mounted pair against `openssl s_server`. Stand-ins use curl, because az, terraform and gh are not in Docker
  Official Images. Sandbox base `buildpack-deps:bookworm-scm`, with kubectl from `KUBECTL_IMAGE`.

- `make live-git`: git in the sandbox on a throwaway repository: status, log -p of
  a secret file, a commit the host sees with real values, checkout of another
  branch, stash; content search refused. Against a git host (HTTPS behind a
  token, SSH with a key; `buildpack-deps:bookworm-scm`): fetch, push, pull, a
  push held for a new secret until approved, clone into the workspace and
  git inside that clone.
  Sandbox base as `live-misc`.
- `make live-aws`: the AWS CLI against a fake AWS that checks each request's
  Signature Version 4 with the real secret. A mounted `~/.aws/credentials` holds
  markers in the sandbox; `sts get-caller-identity`, Secrets Manager and SSM values
  as markers, S3 list, download and a presigned URL, and kubectl with an EKS token
  from the kubeconfig's exec plugin. A key in a workspace file, or a host that is
  not AWS's, needs a console approval. The AWS CLI and kubectl are copied from
  `TOOLS_IMAGE` (default `redactproxy-opencode-base:2.2.7`).
- `make live-pg`: an application's own Postgres connection, against the official
  `postgres` image (`PG_IMAGE`, default `postgres:18-alpine`): one server with TLS
  under the run's CA, one without, one that asks for an MD5 hash. The passwords are
  markers in the sandbox's `.env` (`DATABASE_URL`) and `appsettings.json`
  (`Host=…;Password=…`). psycopg, node-postgres and pgx each connect, write and
  read; `sslmode=disable` and `verify-full`; a query cancelled from the client;
  Alembic up and down. One server's marker toward another waits for a console
  approval, a host outside `uninspected` and the MD5 server without TLS are refused
  with the reason, and no password is in the sandbox or the proxy log. The last
  check, a database on the host machine through `host.docker.internal`, needs
  Docker Desktop and is a `KNOWN GAP` elsewhere. Sandbox base from the `python`,
  `node` and `golang` official images, with the client libraries from PyPI, npm and
  the Go proxy at build time: this one needs the network to build.
- `make live-redis`: an application's own Redis connection, against the official
  `redis` image (`REDIS_IMAGE`, default `redis:8-bookworm`): one server in clear with
  a password and an ACL user, one that speaks TLS only under the run's CA. The
  passwords are markers in the sandbox's `.env` (`redis://:…@host`,
  `redis://user:…@host`, `rediss://`). redis-py (with `AUTH` and with `HELLO`),
  node-redis, ioredis and go-redis each connect, write and read on all three;
  `redis-cli -a <marker> ping` in clear and over TLS. One server's marker toward the
  other waits for a console approval and that server counts no login attempt, a host
  outside `uninspected` is refused with the reason, `CONFIG GET requirepass` closes
  the connection with an alarm, and no password is in the sandbox or the proxy log.
  Sandbox base from the `python`, `node`, `golang` and `redis` official images, with
  the client libraries from PyPI, npm and the Go proxy at build time: this one needs
  the network to build.
- `make live-mysql`: an application's own MySQL connection, against the official
  `mysql` and `mariadb` images (`MYSQL_IMAGE`, default `mysql:8.4`; `MARIADB_IMAGE`,
  default `mariadb:11.4`): a MySQL server as it comes (TLS with a certificate it made
  itself), one without TLS, and a MariaDB server with TLS under the run's CA. The
  passwords are markers in the sandbox's `.env` (`mysql://`, `mysql+pymysql://`,
  `mariadb://`) and `appsettings.json` (`Server=…;Uid=…;Pwd=…`). PyMySQL, mysql2 and
  go-sql-driver each connect, write and read, in clear and over TLS from the client,
  with a `caching_sha2_password` account (the first login after a start and after a
  restart, when the server asks for the password itself, and the cached one) and a
  `mysql_native_password` account; the server image's `mysql` command-line client
  runs a query; mysql2 with the compressed protocol; Alembic up and down. Without TLS, `caching_sha2_password` is refused with the reason until the
  server has cached the password. One server's marker toward another waits for a
  console approval and that server logs no login attempt, a host outside
  `uninspected` is refused with the reason, a password of the sandbox's own goes
  through (over TLS, and under the server's RSA key), and no password is in the
  sandbox or the proxy log. `COM_CHANGE_USER` with a marker is a `KNOWN GAP`. Sandbox
  base from the `python`, `node` and `golang` official images, with the client
  libraries from PyPI, npm and the Go proxy at build time: this one needs the network
  to build.
- `make live-setup`: a launch that is given no policy, no mounts and no store key, in a
  project with a `.env` file and a (temporary) home directory with a kubeconfig of two
  clusters: one question, kubectl works against the fake API of `live-k8s`, the other
  cluster stays on the host, and the second launch is given and asked nothing.

`launch/` is the launcher wrapper the harnesses share (it takes extra Compose
files and leaves the containers up); `live.py` holds the common steps.
The sandbox runs a placeholder instead of OpenCode and commands go in with
`docker exec`.
