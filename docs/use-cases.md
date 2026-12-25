# Use cases

This file is the list of things that are asked of the agent in the sandbox in daily work. Each line is a single scenario from the user's point of view: what the agent does, and which command or file is involved.
The expectation is the same in every scenario: the work really gets done, and the agent and the LLM provider don't see the real secret.
At the end of each line is today's state. Surfaces, optimizations and decisions taken come after the scenarios.

## The big picture / Where we are

The state was worked out again on 2026-12-03 for the `complete` branch: from the code, the unit tests and the live checks under `tools/live`. There is one line of work: `complete` = port-sandbox + linux-sandbox and the parts moved from `archive/mtls-standins` (git shim, certificate/key stand-ins, mTLS, visible host in a keyword connection string) + new brokers and flows.

The [live test] mark shows that the scenario has a check in `tools/live/*/run.py`. All six targets passed on 2026-12-03 (`make live-k8s`, `live-pkg`, `live-misc`, `live-git`, `live-setup`, `live-aws`; 2 KNOWN GAP). The live tests run against the real launcher, real client tools and fake (local fake) services: no real cluster and no real cloud account is used. ✅ lines without a mark rest on unit tests and the code. `make e2e` was not run on this branch. On 2026-12-07 the Postgres login was added on the `postgres-login` branch and the seventh target, `make live-pg`, passed. The same day the Redis login was added and the eighth target, `make live-redis`, passed; that day `live-pg`, `live-redis` and `live-misc` were run. Also the same day the MySQL/MariaDB login was added and the ninth target, `make live-mysql`, passed (1 KNOWN GAP: `COM_CHANGE_USER`); after that `live-mysql`, `live-pg`, `live-redis`, `live-misc` and `live-git` were run.

**Flow:** The OpenCode server runs in the sandbox, the TUI in its own container (or on the host with `tui -host`). The sandbox holds only markers and stand-ins (strict). The workspace is given as a projection, the real workspace is only in the proxy. The sandbox container gets out only through the proxy. DNS queries go to the sinkhole in the proxy and a synthetic address comes back. All TCP is routed to the gateway: if the target isn't in the allowlist it is refused, if it is TLS it is opened with the proxy CA (MITM), and request and reply are inspected at egress. A marker in a request turns into the real value only when it goes to the host that the value is bound to or that the user approved. For identities that need a signature (AWS SigV4, service account JWT, client certificate) the proxy signs again with the real key. The secrets in a reply are turned into markers and given to the sandbox. The git commands in the sandbox run in the proxy, on the real repo. In the request that goes to the LLM provider only the API key marker is swapped for the real key; the provider sees what the sandbox saw, that is, the markers. The user sees the real values only in the TUI outside the sandbox. Approvals are given during the session, from the console in the launcher's terminal.

**ACP (2026-12-09, `postgres-login`):** with `redactproxy launch -agent claude`, Claude Code runs in the sandbox, and the editor on the host speaks ACP over `redactproxy acp` (`docs/acp.md`). It was tried with a script client and the real Claude Code; not yet tried with Zed.

**Scenario state (`complete` + `postgres-login`, 120 scenarios):** 71 ✅ work, 23 ⚠️ partly, 3 ⚠️ not verified, 10 ❌ don't work, 13 ⏭️ not tested. 64 lines have a [live test] mark; in some the check covers only part of the scenario, and the line says which.
The ⏭️ lines were not tried with the tool itself: the tool isn't in the image or its live check wasn't written. In most of them the same protocol is tried with curl (stand-in).
The Kubernetes lines assume that the kubeconfig was given (yes to the question at start, or `-mount`) and that the API server is in the `allow` list. The HTTP lines assume that the host is in the `allow` list.

**The core that works:** HTTPS/HTTP API calls (auth header, Basic, cookie), kubectl (reading, changes, `logs -f`, `exec`, creating a Secret), helm, AWS CLI, git (local and remote), package install and publish, OAuth token flows, WebSocket, mTLS, reading and editing files that contain secrets, build and unit tests.

**The biggest gaps:**

1. **Database protocols** (47-57, 111, 120): in Postgres (54-56, 111; `make live-pg`), Redis (53, 56; `make live-redis`) and MySQL/MariaDB (50, 55, 56, 111; `make live-mysql`) the proxy does the login, what comes after passes as it is and results are not hidden. mssql and mongo pass through a raw tunnel: the marker goes as the password, authentication fails. The agent's own queries are out of scope (the user's decision).
2. **No docker in the sandbox** (37, 76-78, 112).
3. **Streams that can't be inspected, only to an `uninspected` host** (17, 18, 94, 95): port-forward, `kubectl cp`, gRPC. On that host the content isn't redacted, only known values are scanned for.
4. **The tool isn't in the image** (35, 40-45, 75): eksctl, gcloud, az, terraform. Their protocols are tried with curl; the tool is added with `-sandbox-dockerfile`. The languages that the project's files ask for (Go, Rust, Java, .NET, PHP, Ruby, another Python or Node) come by themselves at start.
5. **Hidden internal host** (119): with ProxyJump, the internal hostname is a stand-in in the sandbox, so the bastion can't resolve it.
6. **Git outside the workspace** (73): the image's own git can't get to a private repo through the gateway, the binary reply is refused in strict mode.

---

## Kubernetes: reading and watching

1. Listing the cluster's pods with kubeconfig (`kubectl get pods -A`) — ✅ works [live test]
2. Seeing nodes and their state (`kubectl get nodes -o wide`) — ✅ works (the address column is a 198.19 stand-in, it parses and can be connected to) [live test]
3. Looking at a pod's details and events (`kubectl describe pod <pod>`) — ✅ works
4. Reading pod logs (`kubectl logs <pod> --tail=200`) — ✅ works
5. Following logs live (`kubectl logs -f deploy/<name>`) — ✅ works (flows line by line, redacted) [live test]
6. Watching pods live (`kubectl get pods -w`) — ✅ works
7. Seeing the namespace's events in order (`kubectl get events --sort-by=.lastTimestamp`) — ✅ works
8. Looking at resource usage (`kubectl top pods`) — ✅ works [live test]
9. Changing context and namespace (`kubectl config use-context <ctx>`, `kubectl config set-context --current --namespace=<ns>`) — ⚠️ partly: the copy can be written, the namespace changes [live test]; from the `~/.kube/config` that is asked about only the current context comes, for another context the whole file has to be given with `-mount`
10. Viewing a kubeconfig that has more than one cluster (`kubectl config view`, `~/.kube/config`) — ⚠️ partly: the whole file with `-mount` ✅; from the file that is asked about only the current context goes to the sandbox [live test]

## Kubernetes: changes and access

11. Applying a manifest (`kubectl apply -f k8s/`) — ✅ works (a Secret manifest with a marker: goes after approval) [live test]
12. Looking at the difference before applying (`kubectl diff -f k8s/deployment.yaml`) — ✅ works
13. Restarting a deployment and waiting for the rollout (`kubectl rollout restart deploy/<name>`, `kubectl rollout status deploy/<name>`) — ✅ works
14. Changing the replica count (`kubectl scale deploy/<name> --replicas=3`) — ✅ works [live test]
15. Running a command inside the pod (`kubectl exec <pod> -- env`) — ✅ works (over WebSocket, the output is redacted as text) [live test]
16. Opening an interactive shell in a pod (`kubectl exec -it <pod> -- sh`) — ⚠️ not verified: input and output with `-i` ✅ [live test]; TTY and resize only in unit tests
17. Opening a port-forward to a service and sending a request locally (`kubectl port-forward svc/<name> 8080:80`, `curl localhost:8080`) — ⚠️ partly: only to an `uninspected` host; on an inspected host it is refused, with its reason. The `uninspected` path was not tried live
18. Copying files between a pod and the workspace (`kubectl cp <pod>:/app/config.yaml ./config.yaml`) — ⚠️ partly: only from an `uninspected` host; a text file is redacted, a binary passes as it is [live test]
19. Deleting a resource (`kubectl delete -f k8s/job.yaml`) — ✅ works [live test]
20. Updating the image in a deployment (`kubectl set image deploy/<name> app=registry.example.com/app:1.2.3`) — ✅ works [live test]

## Kubernetes: secrets, configmaps and helm

21. Viewing a base64 secret (`kubectl get secret <name> -o yaml`) — ✅ works (the values are the base64 of the marker)
22. Decoding a single field of a secret (`kubectl get secret <name> -o jsonpath='{.data.password}' | base64 -d`) — ✅ works (the output is a marker) [live test]
23. Creating a secret from literal values (`kubectl create secret generic db --from-literal=password=...`) — ✅ works (the protobuf body is turned into JSON, the real value goes after approval) [live test]
24. Creating a secret from a `.env` file (`kubectl create secret generic app --from-env-file=.env`) — ⚠️ not verified: the same path as 23, not run
25. Creating a pull secret for a private registry (`kubectl create secret docker-registry regcred ...`) — ✅ works (after approval; the nested `auth` field goes with the real value too) [live test]
26. Creating a TLS secret (`kubectl create secret tls web --cert=tls.crt --key=tls.key`) — ✅ works (the sandbox sends the stand-in pair; after one approval each for the certificate and the key, the cluster gets the real pair) [live test]
27. Reading and editing a ConfigMap (`kubectl get configmap <name> -o yaml`, `kubectl edit configmap <name>`) — ✅ works (`kubectl create configmap` is refused if there is a marker in it, `kubectl apply` is tried [live test])
28. Editing a manifest file that has a secret in it (`k8s/secret.yaml`) — ✅ works
29. Installing or upgrading a Helm chart (`helm upgrade --install <name> ./chart -f values.yaml`) — ✅ works (one approval for the marker in the Secret; the release record stays in the cluster with the real values; upgrade and rollback included) [live test]
30. Editing a values file that has a password in it (`values-prod.yaml`) — ✅ works
31. Looking at the values and manifest of an installed release (`helm get values <name>`, `helm get manifest <name>`) — ✅ works (the values are markers; a release installed outside the sandbox included) [live test]
32. Adding a private helm repo and pulling a chart from an OCI registry (`helm repo add --username ... --password ...`, `helm pull oci://registry.example.com/charts/app`) — ⏭️ not tested: helm is in the image but these commands were not tried (stand-in: the repo protocol works with approval, the chart archive passes with `registries`) [live test]

## Cloud CLIs and infrastructure

33. Verifying the AWS identity (`aws sts get-caller-identity`, `~/.aws/credentials`) — ✅ works (with a mounted key, without approval; the proxy signs SigV4 again) [live test]
34. Listing and copying files in S3 (`aws s3 ls`, `aws s3 cp ./build s3://bucket/ --recursive`) — ⚠️ partly: listing, text download, upload and presigned URL ✅ [live test]; binary download is refused in strict mode, chunk-signed upload is refused, `--recursive` was not tried
35. Creating a cluster with eksctl (`eksctl create cluster -f cluster.yaml`) — ⏭️ not tested: eksctl isn't in the image; the SigV4 signature works (33)
36. Getting a kubeconfig for EKS (`aws eks update-kubeconfig --name <cluster>`) — ⚠️ partly: when a kubeconfig generated on the host is mounted, kubectl ✅ with the exec plugin's token [live test]; running the command inside the sandbox was not tried
37. Logging in to ECR (`aws ecr get-login-password | docker login --username AWS --password-stdin <account>.dkr.ecr.<region>.amazonaws.com`) — ❌ doesn't work: no docker in the sandbox
38. Reading a value from Secrets Manager (`aws secretsmanager get-secret-value --secret-id <name>`) — ✅ works (the value is a marker; the shape of a JSON secret is kept) [live test]
39. Reading an encrypted parameter from SSM Parameter Store (`aws ssm get-parameter --name <name> --with-decryption`) — ✅ works (the value is a marker) [live test]
40. Identity and GKE kubeconfig with gcloud (`gcloud auth activate-service-account --key-file=sa.json`, `gcloud container clusters get-credentials <cluster>`) — ⏭️ not tested: gcloud isn't in the image (stand-in: ✅ jwt-bearer exchange with a mounted service account without approval, the proxy signs with the real key; the GKE exec plugin was not tried) [live test]
41. Login and AKS kubeconfig with az (`az login --service-principal ...`, `az aks get-credentials -g <rg> -n <cluster>`) — ⏭️ not tested: az CLI isn't in the image (stand-in: ✅ one approval for the login host, ARM without approval, kubectl with the AKS kubeconfig works with one approval) [live test]
42. Reading a secret from Azure Key Vault (`az keyvault secret show --vault-name <kv> --name <name>`) — ⏭️ not tested: az CLI isn't in the image (stand-in: ✅ one approval for the vault, the secret comes as a marker) [live test]
43. Initializing Terraform with remote state and taking a plan (`terraform init`, `terraform plan`) — ⏭️ not tested: terraform isn't in the image
44. Applying a Terraform change (`terraform apply`) — ⏭️ not tested: terraform isn't in the image
45. Reading Terraform outputs and state (`terraform output -json`, `terraform state show <resource>`) — ⏭️ not tested: terraform isn't in the image (stand-in: ✅ reading state from an HTTP backend works with approval, sensitive output comes as a marker) [live test]
46. Editing a variables file that has a secret in it (`terraform.tfvars`) — ✅ works

## Databases

47. Connecting to PostgreSQL and running a query (`psql "postgresql://user:pass@host:5432/db" -c "select ..."`) — ⏭️ not tested: psql isn't in the image. The proxy now does the login (56); results come to the sandbox in clear, the suggested way for the agent's query is the user's own MCP server
48. psql that takes the password from a file or an environment variable (`~/.pgpass`, `PGPASSWORD`) — ⏭️ not tested: psql isn't in the image. `~/.pgpass` doesn't bind the password to the host, the first login asks for approval at the console; `PGHOST` and `PGPASSWORD` standing side by side in the same file do bind
49. Taking and restoring a PostgreSQL dump (`pg_dump`, `pg_restore`) — ⏭️ not tested: the tools aren't in the image. The dump comes to the sandbox in clear
50. Connecting to MySQL (`mysql -h host -u user -p db`) — ✅ works: the client doesn't send the password, it sends its scramble with the server's nonce; the proxy recognizes the marker from its scramble and gives the server the scramble of the real password (opened with `allow HOST:PORT` at the console, `localhost` too). The `mysql` client connects to MySQL 8.4 (a `caching_sha2_password` and a `mysql_native_password` account) and MariaDB 11.4 and runs queries [live test]. The password is bound to the host by a `mysql://...@host` URL in `.env`, by `Server=...;Pwd=...` or by a `MYSQL_HOST` standing beside it; if it isn't bound, the first login asks for approval at the console. `caching_sha2_password` wants the password itself each time the server has restarted: the proxy gives it only inside TLS, even if the certificate isn't verified (the MySQL 8 default is self-signed); on a server without TLS that login is refused. Other auth methods (`sha256_password`, ed25519, PAM, MFA) and `COM_CHANGE_USER` don't work. Results come to the sandbox in clear. The `mariadb` client was not tried
51. Connecting to SQL Server (`sqlcmd -S host -U sa -P ... -Q "select ..."`) — ❌ doesn't work: raw tunnel, the marker password doesn't pass authentication
52. Connecting to mongodb (`mongosh "mongodb+srv://user:pass@cluster.example.com/db"`) — ❌ doesn't work: raw tunnel, the password is a marker; the SRV query comes back empty too
53. Connecting to Redis with a password (`redis-cli -h host -a ... ping`) — ✅ works: the marker goes with `-a`, the proxy swaps the password in `AUTH` for the real one (opened with `allow HOST:PORT` at the console, `localhost` too); over TLS with `rediss://` too [live test]. The password is bound to the host by a `redis://:...@host` URL in `.env` or by a `REDIS_HOST` standing beside it; if it isn't bound, the first login asks for approval at the console. Without TLS the password goes in clear between the proxy and the server (the user's decision). Results come to the sandbox in clear; a `CONFIG GET requirepass` reply closes the connection
54. Connecting to a database that requires TLS (`psql "sslmode=verify-full sslrootcert=ca.crt ..."`) — ⚠️ partly: in Postgres `sslmode=verify-full` works with the sandbox's trust store (`sslrootcert=system`; psycopg, node-postgres, pgx), the proxy verifies the TLS that goes to the server [live test]. With the server's own `ca.crt` file it doesn't work: the certificate the client sees is the proxy's. psql itself was not tried
55. Running a migration (`dotnet ef database update`, `alembic upgrade head`, `npx prisma migrate deploy`) — ⚠️ partly: in Postgres and MySQL (with PyMySQL) `alembic upgrade head` and `downgrade base` work [live test]. `dotnet ef` and prisma were not tried; other databases don't work
56. Connecting the application to the database with the connection string in the config (`appsettings.json`, `DATABASE_URL`) — ⚠️ partly: Postgres works. The application sends the marker in the password's place, the proxy does the login with the real password (opened with `allow HOST:PORT` at the console, `localhost` too); psycopg, node-postgres and pgx connect, write and read, a marker going to another host waits for approval [live test]. Redis works too: with the `redis://` and `rediss://` URLs in `.env`, redis-py, node-redis, ioredis and go-redis connect, write and read [live test]. MySQL and MariaDB work too: with the `mysql://`, `mysql+pymysql://` and `mariadb://` URLs in `.env` and the `Server=...;Uid=...;Pwd=...` in `appsettings.json`, PyMySQL, mysql2 and go-sql-driver connect, write and read, with the client on TLS or without; a marker going to another server waits for approval [live test]. The .NET application itself was not tried. The rows come to the sandbox in clear: only a development or test database. SQL Server and MongoDB don't work
57. Connecting to a database inside the cluster over port-forward (`kubectl port-forward svc/postgres 5432:5432`, `psql -h localhost`) — ❌ doesn't work: port-forward only to an `uninspected` host; the DB password is still a marker
58. Editing the connection string in a config file, for example changing the host or the database name (`appsettings.Production.json`) — ✅ works (server, database and options are visible; each password is a separate marker)

## Git

59. Cloning a private repo over HTTPS with a token (`git clone https://github.com/org/repo.git`) — ✅ works (into the workspace; the token from a mounted `~/.git-credentials` or `.netrc`, the proxy sends it; a clone outside the workspace ❌, KNOWN GAP) [live test]
60. Cloning a private repo over SSH (`git clone git@github.com:org/repo.git`) — ⚠️ not verified: fetch and push over SSH ✅ (62); clone over SSH was not tried
61. Committing and pushing over HTTPS (`git commit`, `git push origin <branch>`) — ✅ works (the commit on the host with the real values; a push that adds a new secret that isn't on the remote waits for approval) [live test]
62. Pushing over SSH (`git push`, `~/.ssh/id_ed25519`) — ✅ works (with `-ssh-key` and `-ssh-known-hosts`; the key is in the proxy) [live test]
63. Pulling remote changes (`git fetch`, `git pull --rebase`) — ✅ works (the incoming files reach the sandbox redacted) [live test]
64. Pulling private submodules (`git submodule update --init --recursive`) — ❌ doesn't work: submodules are not supported; while there is a submodule in the index, commands that look at files or the index (`status`, `diff`, `add`, `commit`, `pull`) are refused, only those that just read the repo (`log`, `show`, `remote -v`, `rev-parse`, `branch`, `tag`) work
65. Git that takes the token from a saved credential (`~/.git-credentials`, `git config credential.helper`) — ✅ works (the file is asked about at start or mounted; the credential helper is not run, the proxy sends the token) [live test]
66. Opening and listing PRs with the GitHub CLI (`gh pr create`, `gh pr list`) — ⏭️ not tested: gh is in the image but it wasn't tried itself (stand-in: ✅ REST calls with the token from a mounted `hosts.yml` work without approval) [live test]
67. Looking at a file that contains secrets in history and diff (`git log -p -- .env`, `git diff`) — ✅ works (the output is redacted, the same markers as in the file) [live test]
68. Working with a GitLab or Azure DevOps repo on your own server (`git clone https://gitlab.example.com/grup/repo.git`) — ✅ works (the host has to be in `allow`; the remotes from `.git/config` at start) [live test]

## Package managers and container registries

69. Installing an npm package from the public registry (`npm install`) — ✅ works (the default policy contains the public registries)
70. Installing a package from a private npm registry with a token (`_authToken` in `.npmrc`) — ✅ works (the host has to be in `allow` and `registries`)
71. Publishing an npm package (`npm publish`) — ✅ works (the token goes only to its own host) [live test]
72. Installing Python packages, public and private index (`pip install -r requirements.txt`, `pip.conf` or `--index-url https://user:pass@...`) — ✅ works (private index, without approval) [live test]
73. Downloading Go modules, private module included (`go mod download`, `GOPRIVATE`, `~/.netrc`) — ⚠️ partly: public ✅; a private module is fetched outside the workspace with the image's git, the binary reply is refused in strict mode (KNOWN GAP) [live test]
74. Pulling dependencies from a private repo with Maven or Gradle (`~/.m2/settings.xml`, `gradle.properties`) — ✅ works (both with one approval each; Maven `<password>` is now a marker) [live test]
75. Restoring packages from a private feed with NuGet (`dotnet restore`, `nuget.config`) — ⏭️ not tested: dotnet isn't in the image; `NuGet.Config` is among the files asked about at start
76. Logging in to a private registry (`docker login registry.example.com`, `~/.docker/config.json`) — ❌ doesn't work: no docker daemon and socket in the sandbox
77. Pulling an image from a private registry (`docker pull registry.example.com/app:1.2.3`) — ❌ doesn't work: no docker daemon and socket in the sandbox
78. Building an image and pushing it to a private registry (`docker build -t ...`, `docker push ...`) — ❌ doesn't work: no docker daemon and socket in the sandbox

## HTTP APIs

79. Starting https traffic (`curl https://api.example.com/health`) — ✅ works
80. API call with a Bearer token (`curl -H "Authorization: Bearer $TOKEN" ...`) — ✅ works (one console approval if not bound) [live test]
81. API call with Basic auth (`curl -u user:pass ...`) — ✅ works (one console approval if not bound) [live test]
82. Sending an API key in a header (`curl -H "X-API-Key: ..." ...`) — ✅ works (one console approval if not bound)
83. Sending an API key in the query string (`curl "https://api.example.com/v1/items?api_key=..."`) — ⚠️ partly: the URL position isn't bound, console approval is required
84. Logging in and sending the next requests with the returned JWT (`POST /login`, then `Authorization: Bearer <jwt>`) — ⚠️ partly: the password in the login body asks for approval; the returned JWT goes without approval to the host that its `aud` field names
85. Getting a token with OAuth client credentials (`curl -d "grant_type=client_credentials&client_id=...&client_secret=..." https://auth.example.com/oauth/token`) — ✅ works (one approval of the login host for the client secret; the resulting token goes to the `aud` host without approval, to another host it is refused) [live test]
86. Renewing the access token with a refresh token (`grant_type=refresh_token`) — ✅ works (device-code login and five renewals in a row without approval; the refresh token and device code are markers in the sandbox) [live test]
87. Looking into a JWT (`cut -d. -f2 | base64 -d`) — ✅ works (JWT stand-in: the header is real, `exp` / `aud` can be read in the payload, the signature is fake) [live test]
88. Sending a message to a webhook (`curl -X POST https://hooks.slack.com/services/...`) — ✅ works (the host in the URL is visible, the secret path is a marker; one approval per host) [live test]
89. Testing a webhook request signed with a secret (`X-Hub-Signature-256` header, HMAC) — ❌ doesn't work: the signature is computed with the marker, there is no HMAC broker
90. Calling an external API from application code with an SDK (a script that runs with `STRIPE_API_KEY`, `OPENAI_API_KEY`) — ✅ works (hosts that have a provider rule; others approval)

## WebSocket and gRPC

91. Starting wss traffic (`wscat -c wss://api.example.com/ws`) — ✅ works (text messages in both directions, redacted; binary messages only on an `uninspected` host) [live test]
92. A WebSocket connection that authenticates with a token (`wscat -c wss://... -H "Authorization: Bearer ..."`) — ✅ works (the token turns into the real value in the handshake, one approval if not bound; a marker in a message is not put back) [live test]
93. Reading a reply that streams as server-sent events (`curl -N https://api.example.com/stream`) — ✅ works (each event is read whole like a short reply and passes as soon as it arrives; on an event that is over 8 MiB on its own the stream is cut)
94. gRPC call over TLS (`grpcurl api.example.com:443 list`) — ⚠️ partly: HTTP/2 is there; gRPC only to an `uninspected` host, on another host it is refused, with its reason. Not tried live
95. gRPC call with a token (`grpcurl -H "authorization: Bearer ..." api.example.com:443 pkg.Service/Method`) — ⚠️ partly: like 94; the metadata is handled with the header rules. Not tried live

## Observability

96. Reading a dashboard from the Grafana API (`curl -H "Authorization: Bearer <token>" https://grafana.example.com/api/dashboards/uid/<uid>`) — ✅ works (one console approval if not bound)
97. Uploading a dashboard or datasource to Grafana (`POST /api/dashboards/db`, `POST /api/datasources`) — ⚠️ partly: the datasource password in the body asks for approval
98. Running a query in Prometheus (`curl "https://prometheus.example.com/api/v1/query?query=up"`) — ✅ works
99. Searching logs in Loki or Elasticsearch (`logcli query '{app="api"}'`, `curl -u user:pass https://es.example.com/_search`) — ✅ works (one console approval if not bound)

## Reading and editing files that contain secrets

100. Reading a `.env` file and adding a new variable (`.env`, `.env.local`) — ✅ works (reading [live test])
101. Editing the settings in `appsettings.json` (`appsettings.json`, `appsettings.Development.json`) — ✅ works
102. Editing the environment variables in a Docker compose file (`docker-compose.yml`) — ✅ works
103. Reading and editing a kubeconfig, for example adding a new context (`~/.kube/config`) — ⚠️ partly: the copy in the sandbox is read and written [live test]; the change doesn't come back to the file on the host, the copy is written again at the next start
104. Inspecting a certificate and key file (`openssl x509 -in tls.crt -noout -text`, `openssl rsa -in tls.key -check`) — ✅ works (the stand-in pair parses; the fields are not the real certificate's) [live test]
105. Verifying that a certificate and a key match (`openssl x509 -noout -modulus`, `openssl rsa -noout -modulus`) — ✅ works (the stand-in pair matches each other) [live test]
106. Editing secret references in a CI file (`.github/workflows/deploy.yml`, `.gitlab-ci.yml`) — ✅ works
107. Searching the workspace for where a value occurs (`grep -rn "DATABASE_URL" .`) — ✅ works

## Building, running and testing the application

108. Building the application in the workspace (`go build ./...`, `dotnet build`, `npm run build`, `mvn package`) — ✅ works (the start finds the language and its version from the project's files and brings them; `-no-tools` turns it off)
109. Running the application locally with `.env` and sending requests (`npm run dev`, `curl localhost:3000`) — ⚠️ partly: it runs; `.env` values are markers, Postgres, Redis and MySQL/MariaDB are opened with `allow HOST:PORT`, it can't connect to another DB (56)
110. Running unit tests (`go test ./...`, `pytest`, `npm test`) — ✅ works
111. Running integration tests that go to a real database or service (`DATABASE_URL=... pytest tests/integration`) — ⚠️ partly: HTTP services, Postgres, Redis and MySQL/MariaDB work; with `DATABASE_URL` in `.env` psycopg or PyMySQL, with `REDIS_URL` redis-py connect, write and read [live test]. pytest itself was not run; other databases don't work
112. Bringing up dependent services with compose and connecting the application to them (`docker compose up -d`) — ❌ doesn't work: no docker daemon and socket in the sandbox
113. Reading the application's error output and log and debugging (a stack trace with a connection string in it) — ✅ works

## mTLS and SSH

114. HTTPS request with a client certificate (`curl --cert client.crt --key client.key --cacert ca.crt https://...`) — ✅ works (the mounted pair is a stand-in in the sandbox; after one approval for the host the proxy presents the real pair. A pair in the workspace is not presented) [live test]
115. Working with a kubeconfig that authenticates with a client certificate (`client-certificate-data`, `client-key-data`) — ✅ works (a stand-in pair in the copy; the real certificate is presented only to the context's server, without approval. In a unit test; there is no live check)
116. Connecting to an internal service signed with a private CA (`curl --cacert ca.crt https://internal.example.com`) — ⚠️ partly: ✅ with `-upstream-ca-file` or the CA of a mounted kubeconfig [live test]; a CA file in the workspace with `--cacert` is not verified (the sandbox sees the proxy CA, the file is a stand-in)
117. Connecting to a server over SSH and running a command (`ssh user@host 'systemctl status app'`) — ⚠️ partly: ssh-agent + `uninspected` raw tunnel works [live test]; the content is not redacted
118. Copying files to a server (`scp ./app user@host:/opt/app/`, `rsync -az ./dist/ user@host:/var/www/`) — ⚠️ partly: ssh-agent + `uninspected` raw tunnel, the content is not redacted
119. Connecting to an internal server through a bastion (`ssh -J bastion user@internal`, `~/.ssh/config`) — ⚠️ partly: the bastion works; because the internal hostname is hidden in the sandbox, it doesn't work with a config that has ProxyJump ready (KNOWN GAP) [live test]
120. Opening an SSH tunnel and reaching an internal service (`ssh -L 5432:db.internal:5432 user@bastion`) — ⚠️ partly: the tunnel is inside raw SSH (not tried); the DB password behind it is still a marker

---

## Modification surfaces

The surfaces that the proxy has to hide without breaking the work, and put back when the time comes.
"Putting back" is done in five places: gateway/egress requests (to a bound or approved host), the LLM provider's auth header, the TUI on the host, writing back to the workspace, git in the proxy.

| Surface | What is done today | Limit | Scenarios |
|---|---|---|---|
| Domain / hostname | Internal names (`svc.cluster.local`, `internal`, `corp`...), names under `-declared-domains` and learned names are hidden. The stand-in is `h<hex>.redacted.test`: it parses like a hostname, the sinkhole resolves it, the gateway connects to the real host. | Public names are not counted as secrets. Most cloud names (RDS, ELB) are not caught. A known name written in clear is refused. Only the proxy resolves a stand-in: given to another server (bastion), it doesn't resolve. | 2, 3, 79, 116, 119 |
| IP | The IPv4 stand-in is from `198.19.0.0/16`, the IPv6 stand-in from `2001:db8::/32`. An IPv4 stand-in parses and, when connected to, goes to the real address. The stand-in of an IP range (`10.1.0.0/16`) is a range of the same length, a wide one from inside `240.0.0.0/4` or `4000::/3`. IP literals enter the allowlist with a CIDR rule. | An IPv6 stand-in can't be connected to (IPv6 is dropped in the sandbox). An address's stand-in is not inside the stand-in of the range that the address is in: the question "is this address in this network" says no in the sandbox. Loopback and unspecified addresses, `localhost`, `172.17.0.1` and addresses everybody knows (public DNS resolvers, documentation ranges, broadcast, multicast, `169.254.169.254`) are not counted as secrets. A known IP written in clear is refused. | 2, 3, 117 |
| E-mail address | The stand-in is `e<12 hex>@redacted.example.com` (`E` for an address with capital letters): validators count it as an address, the mail goes to nobody. In a file the sandbox writes, it turns back into the real address. | Personal data: the real address is not put into a request, the request is refused without asking for approval (except the signed assertion of a mounted service account and a helm release going back to its cluster). Code that looks at the domain part always sees the same domain. Addresses like `git@`, `noreply@` and `example.com` are not counted as secrets. An address in a secret file (`.env`), these included, is a token as before: it looks the same, and it is put into a request like a token, only toward a bound or approved host. | 71, 72 |
| Server CA trust | The sandbox trusts only the proxy CA. The proxy verifies the real server with the system roots + `-upstream-ca-file` + the CAs of mounted kubeconfigs. | A client with pinning needs `passthrough` + `uninspected`, then there is no inspection. | 1-14, 54, 79, 116 |
| Certificate / public key (as data) | For a PEM certificate, private key and public key, stand-ins that match each other and parse: of the same type (RSA, the same curve, Ed25519), keys in the same format (PKCS#1, SEC 1, PKCS#8), one written on a single line with `\n` in `.env` and in code on a single line too; the certificate is signed with its own key. The stand-in public key verifies what the sandbox signed with the stand-in key. A stand-in in a request body turns into the real value with approval. | A pair in the workspace is only data: no trust and no client-cert presentation. An encrypted key, PKCS#12, a binary keystore are a single marker. The stand-in's fields are not the real certificate's. The stand-in public key doesn't verify what the real key signed. SSH, PGP and JWK public keys are markers. | 26, 104, 105 |
| Private key | A key in a mounted file is a stand-in, the real one is in the proxy: it presents the client certificate, signs SigV4 and service account JWTs. SSH keys through ssh-agent. Other PEM / OpenSSH / PGP blocks are markers. | An encrypted SSH key can't be used. No HMAC signature. | 26, 40, 60, 62, 104, 114, 117-120 |
| Client certificate (mTLS) | The pair in a kubeconfig and in mounted files becomes a stand-in. When the sandbox presents the stand-in, the proxy presents the real certificate: for a kubeconfig only to the context's server, without approval; for a file that names no server, with approval per host. | A certificate given by path (`client-certificate:`), an encrypted one or one that isn't PEM stays a marker. A pair in the workspace is not presented. | 114, 115 |
| JWT | Stand-in: the header is real, the claims in the payload that are not secrets (`exp`, `aud`) can be read, the signature is fake. A JWT that came in a reply goes without approval to the host that its `aud` names, another host asks for approval. An assertion signed with a mounted service account key is signed again with the real key on its way to the provider's host. | RS256 assertions only. Signing with a key in the workspace asks for approval. | 40, 84, 85, 87 |
| OAuth form fields | The refresh token and device code that a host gave go back to the same host in a form field without approval. | In another field or to another host it asks for approval. The client secret asks for approval the first time. | 85, 86 |
| AWS SigV4 | The sandbox signs with the marker, the proxy signs again with the real key: header, presigned URL, EKS token. A mounted key, and the keys STS gives under it, go to AWS hosts without approval. | A key in the workspace and a host outside AWS ask for approval. Chunk-signed upload is refused. A key that came with SSO `GetRoleCredentials` and `AssumeRoleWithWebIdentity` asks for approval. | 33-39 |
| base64 and other encodings (detection) | Decoded up to 2 layers before detection: base64, percent, `\u` / `\x`, hex. Known values match in their encoded forms and in pieces too. The base64 of a text in a reply is redacted inside and given as base64 again (it stays decodable). | 3 layers and more, base32/58/85, UTF-16 slip through (recorded in tests). | 21, 22, 28, 41, 87 |
| Marker inside base64 (request body) | It is decoded, the marker turns into the value, it is encoded back with the same alphabet; 2 layers nested too. It always asks for console approval. | The first request gets a 403, the agent has to try again. Never done on public-surface hosts. | 11, 23, 24, 25 |
| HTTP Authorization / API key headers | A marker turns into the value in these cases: a provider rule matches the host (github, gitlab, slack, stripe, openai...), that host gave the value, a credential file bound it or the user approved. Otherwise 403 + approval queue. | No HMAC. | 66, 70, 80, 82, 90, 96 |
| Basic auth (`base64(user:marker)`) | In a header it is decoded, the marker turns into the value and it is encoded back. In a file (`docker auth`, npm `_auth`) the `user:<marker>` form is kept. | `base64(user:password)` without context is not caught. | 72, 74, 75, 81, 99 |
| Cookie | A `Set-Cookie` value of 16 characters and more becomes a `token` marker and goes back only to that host, in the `Cookie` header. | A short cookie passes in clear. | 84 |
| URL userinfo / query / path | The userinfo password becomes a marker and is bound to that host. In a webhook URL the scheme and host stay visible, the secret path is a marker. A marker in the query or path asks for console approval and is put in its place with `/` kept. | There is no binding for the URL position, one approval per host. | 47, 72, 83, 88 |
| Request body (JSON / form) | A marker turns into the value with approval. A known value that comes from the sandbox in clear is turned into a marker, an alarm is raised. | Outside the OAuth form fields there is no binding for the body, it asks for approval. | 84, 85, 97 |
| Declared passwords (declared) | Launch writes what `discover` finds in the workspace straight into the encrypted store. It is added to with `-declared-file` and `-kube-context`. It is caught everywhere by exact match, in its encoded forms too. | Values of 4-5 characters are not declared, they are written as a password that matches as a whole word. Those shorter than 4 characters and ordinary words (`admin`, `postgres`, `changeme`; the list is `internal/detect/words.go`) are left to the detectors: hidden where found, passing in clear elsewhere. | 100, 101, 113 |
| Password detection (undeclared) | Key name context (`password`, `secret`, `token`...), JSON key, XML element text, a setting whose name is a separate string (`os.Setenv("X", "…")`, `ENV["X"] = "…"`, header), a name and value standing in the same object (`{"name": "X", "value": "…"}`, the order doesn't matter; JSON, YAML, Terraform, `<add key= value=>`, code), a command option (`--password …`, `docker login -p …`), the cells of a Jupyter notebook (read like a file in their own language), `ENV X …`, SQL's `PASSWORD '…'`, a setter, `.netrc`, `.pgpass`, PgBouncer's `userlist.txt` (or the file that `auth_file` in `pgbouncer.ini` points to), gitleaks rules. JSON values marked `sensitive` in a reply (Key Vault, tfstate, Secrets Manager). | A value the dictionary doesn't know passes; so does a password whose name stands only in the column header of a table (CSV, SQL `INSERT`), and a password in a program's own syntax (`vault login …`, `htpasswd -nb admin …`). Outside a secret file, a password that was found only by its key name and is made of letters only (`password: sunshine`) is hidden where found and passes in clear elsewhere; with `mode: paranoid` it matches everywhere. In a source file (Go, JS/TS, Python, Java...) a value found by key name or host form counts only in a string, in a comment and in text between tags, code stays as it is; a value that is a name in the code when the session starts (`time.Local`) is hidden only where found (`docs/opencode.md`, "Code in a source file"). | 30, 42, 45, 46, 74, 100-102, 106 |
| Connection string, URL form | The password is a marker, the rest of the URL stays usable. So is the schemeless form of Go's MySQL driver (`app:...@tcp(host:3306)/db`, `@unix(...)`, `@/db`); in it the password may contain `@` and `/`. | Putting back in a DB protocol is only in the Postgres, Redis and MySQL/MariaDB login. If the password has `@ / # ?` it can slip through. | 47, 52, 56, 58 |
| Connection string, keyword form (ADO.NET, ODBC, libpq, StackExchange.Redis) | Server, database and options are visible; each password or key is a separate marker. | Pairs that don't say where to connect are a single marker as a whole. Putting back in a DB protocol is only in the Postgres and MySQL/MariaDB login (`Host=...;Password=...` and `Server=...;Pwd=...` bind the password to the host). | 51, 56, 58, 101 |
| Kubernetes Secret (JSON and protobuf) | A `data` value is the base64 of the marker, `stringData` is the marker. List, table, watch and `last-applied-configuration` included. `dockerconfigjson` is decoded two layers. The protobuf body of `kubectl create secret` is turned into JSON and the markers are put in their places with approval. | In another protobuf body (ConfigMap) a marker is refused, `kubectl apply` is tried. A YAML reply that contains a Secret is cut (kubectl is forced to JSON anyway). | 21-28 |
| Helm release | When the `helm.sh/release.v1` Secret is read, its inside is opened and redacted. When it is written, the real values are put back: only to the cluster it came from, its own values without approval. | If there is a marker that can't be resolved, the write is refused (403). A marker that came from elsewhere asks for body approval. | 29, 31 |
| Kubernetes streams | A log is redacted as a whole text, `logs -f` line by line, a watch event by event. `exec` / `attach` over WebSocket (v5), redacted as text. | `cp` and `port-forward` only to an `uninspected` host. SPDY is refused. | 4-6, 13, 15-18 |
| kubeconfig | Only the current context from the `~/.kube/config` asked about at start, or the whole file with `-mount`. The token becomes a marker and is bound to the context's server. The CA line is deleted, the client-cert pair is a stand-in. The copy is the sandbox's, it can be written. The EKS exec plugin runs in the sandbox. | Changes don't go back to the host. The GKE and kubelogin plugins were not tried. A JSON or flow-style kubeconfig is not asked about. | 1-14, 36, 40, 41, 103, 115 |
| Environment variables | The `-env-file` and `-env NAME` values become markers, with variable name context. | A marker is useful only where there is a way to put it back. | 48, 80, 90, 109, 111 |
| Names in another language | `SIFRE`, `db_şifresi`, `parolanız`, `gizli anahtar`, `Passwort`, `mot de passe`, `пароль`, `密码`... They count where the English one counts, with the same exceptions: with their suffixes, with or without accents, in capital or small letters. | `anahtar`, `gizli`, `clave`, `chiave`, `Schlüssel` on their own don't count: mostly they mean something else. In Italian `parola` means "word", the words beside it are looked at. `SIFRE_SURESI=3600` is hidden in a secret file. | 46 |
| Credential files (`.npmrc`, `.netrc`, `.docker/config.json`, `.git-credentials`, `.aws/credentials`, `gh/hosts.yml`, `settings.xml`, `pip.conf`, `NuGet.Config`, `.pgpass`) | They are searched for in their standard places, asked about once, the answer is stored. They are scrubbed with a strict profile. A value in them is bound to its own host, the host is added to `allow`. | There is no way to put back for `.pgpass`. Hosts that the file doesn't name (AWS endpoints) need an `allow` by hand. | 33, 48, 65, 70, 73, 76 |
| SSH | The key is in the ssh-agent in the proxy, the sandbox can only have it sign. The host must be in `allow` with `:22` and in `uninspected`. Host keys from the `-ssh-known-hosts` copy. Git's SSH remotes through the proxy, without needing `uninspected`. | Raw tunnel: the content is not inspected, not redacted. `uninspected` covers that host's HTTPS too. | 60, 62, 117-120 |
| Git | The `.git` in the sandbox is empty. Git commands about the user's repo run in the proxy on the real repo, the output is redacted. Remotes are pinned from `.git/config` at start. Before a push the added lines are scanned, a new secret waits for approval. A clone inside the workspace works as its own repo. | No `remote add` / `set-url`, content search (`git grep`, `log -S`), submodule, LFS, hook, `-c`. Tools that read `.git` themselves (libgit2, go-git) can't find a repo. A command that has nothing to do with that repo is run by the image's git, and passes through the gateway. | 59-68, 73 |
| Workspace files | Each file and file name is redacted and put into the projection. The lines the agent writes are merged into the real file. | A marker turns into the value only in the file that already holds that value. Archives are not in the projection; the only exception is a `gradle-wrapper.jar` whose SHA-256 is one of those Gradle publishes. | 28, 30, 46, 58, 100-107 |
| WebSocket / HTTP/2 / gRPC | WebSocket text messages are redacted in both directions; a marker in a handshake header is put back. HTTP/2 on both sides. | A marker in a message is not put back. Binary messages and gRPC only to an `uninspected` host (known values are scanned for). | 91, 92, 94, 95 |
| Binary and archive replies | Refused in strict mode. On registry hosts it flows with a known-value scan; so does a file that an allowed host gives to everybody (plain GET without login, HTTPS, public address; an archive up to 64 MB is opened and searched). | Nested archives, xz / zstd are not scanned. Binary download from S3 and the pack reply of git outside the workspace hit this rule too. | 34, 69-75, 108 |

## Optimizations

### Agent suggestion

Things beyond the core that make the agent's work easier.

- The `kubectl get secrets` output keeps its structure: a `data` value is the base64 of the marker, `base64 -d` gives the marker, plain fields like namespace and username stay visible. **Done** (`internal/egress/kube.go`).
- Opening the real value of a selected secret to the agent. **Partly:** only with `fp N` at the console (or `fp MARKER`, with the stand-in itself too), permanently and per value. It works for a value found from `.env` too; a value in `-declared-file` and the vendor key are refused. There is no rule per secret or namespace.
- The same value is the same marker everywhere, its type is written in the name (`__redacted_password_...__`). The agent can compare and search values. A password written escaped in a URL (`postgres://app:Zq7%2FkP2m@…`) is the same marker as the one in `.env` too; when it is put back, it is written with its escapes in a URL and without them elsewhere. **Done** (`internal/marker`, `internal/detect/escapes.go`).
- A credential that comes together with its target works without asking for approval (URL userinfo, `.netrc`, `.npmrc`, docker config, `.git-credentials`, kubeconfig, token and cookie that came from a reply, a JWT whose `aud` points to the host, a mounted AWS key, a provider rule). **Done** (`internal/fsproj/bindings.go`, `internal/egress/rules.go`).
- A refused request says why: `redaction proxy: <rule>`, 403 / 421 / 501 / 502. It gives no value name. In the refusal of `kubectl create configmap` it also says what to do. **Done.**
- The shape of the value is kept: in a URL only the password is a marker, the base64 of `user:<marker>`, the base64 of the marker in a Secret, the host in a webhook URL, the server and database in a keyword connection string. **Done.**
- Format-preserving stand-in. **Done:** for IP, hostname, e-mail address, JWT, certificate and key (`internal/standin`). Password and token stay markers (decision); Laravel's `APP_KEY` is a stand-in of the same length.
- An application's own key (`JWT_SECRET`, `secret_key_base`) has a stand-in of the same length and kinds of characters, which begins with `facade` (decided 2026-12-25). **Done** (`internal/standin/key.go`).
- Telling the model what the `198.19.x.x` and `.redacted.test` values are. **Not done.**
- kubectl is forced to JSON (protobuf is removed from `Accept`), so that every reply can be redacted. **Done** (`internal/egress/request.go`).
- Streaming replies: SSE, `kubectl get -w`, `kubectl logs -f`, exec and WebSocket text flow. A reply over 8 MiB passes in pieces and is read as carefully as a short one: JSON item by item, other text with the 16 KiB before it. **Done** (`internal/egress/events.go`, `longjson.go`, `internal/detect/stream.go`).
- Seeing git history and diff, commit, fetch, pull, push, clone. **Done** (`internal/gitexec`).
- Turning `git@host:` addresses into HTTPS. **Not verified:** it concerns only git outside the workspace; inside the workspace the proxy connects to the remote itself.
- Dependency directories (`node_modules`, `.venv`...) are not scanned and don't go into the projection, the start is fast. **Done.** The cost: the agent installs the dependencies itself once in the sandbox; in later starts they are there.
- Start without flags: the store key by itself, the default policy, credential files asked about once and remembered, settings kept per project. **Done** [live test: `live-setup`].
- At each start the self-test reports CA trust per tool (`tls-<tool>`). **Done** (`internal/selftest`).

### Out-of-the-ordinary information transfer

Unusual encodings and data in the form of leaking.

- Nested base64 detection. **Partly:** up to 2 layers (`internal/detect/decode.go`). 3 and 4 layers are a recorded leak.
- Other encodings. **Partly:** percent, `\u` / `\x`, hex and line-wrapped base64 (keys inside YAML) are decoded. base32/58/85, uuencode, HTML entity, quoted-printable, compressed and base64'd data are not decoded (`behavior_encoding_test.go`). UTF-16, UTF-32 and Windows-1254 are read only in workspace files (`internal/fsproj/encoding.go`), not in replies and not inside another text.
- Encoded and split forms of a known value: the 3 shifts of base64, URL and JSON escapes, pieces of fixed length. **Done** (`internal/detect/known.go`). A piece that is plain text (the host of a URL, the words of a sentence) is not counted as a known value; the pieces of a random secret are counted. A piece of a JWT or a structured document is no longer changed inside unrelated base64.
- ROT13, a reversed or split string. **Not done.**
- Putting back a marker inside base64 in a request body. **Done**, always with approval, up to 2 layers.
- Two layers of base64 in a Kubernetes Secret (`dockerconfigjson`). **Done.**
- Carrying a value inside a DNS name. **Done:** NXDOMAIN + alarm. No query is forwarded outside (`internal/sinkhole`).
- A known value that comes from the sandbox in clear. **Done:** it is turned into a marker + alarm (for IP and hostname a notice, not an alarm). If it is in a binary body or in a header name, the request is refused.
- A percent-encoded value in path / query, a header name, a custom HTTP method. **Partly:** there are recorded leaks (`behavior_audit_request_test.go`).
- Hosts that can turn public (github, slack, pastebin, s3...): a marker is resolved only in the auth header. A webhook path is resolved with approval (88). **Done** (`internal/gateway/policy.go`).
- `git push` content: the lines the push adds are scanned, a secret that isn't on the remote waits for approval, a commit that contains a marker never goes. **Partly:** files that git counts as binary are not scanned. The pack of git outside the workspace is opened and scanned; a gzip file inside the repo and a thin-pack delta slip through.
- Archives and binaries. **Partly:** refused in strict mode. There is a byte scan on registries, and on a file that an allowed host gives to everybody too (`egress.publicFile`). The published files of PyPI, Go, RubyGems, crates.io and Maven Central pass as they are even if they contain a known value (`egress.published`): the install verifies hashes, the content is open to everybody. Nested archives, xz / bzip2 / zstd / 7z are not scanned.
- Stacked or unknown `Content-Encoding`. **Done:** refused.
- Signing with a guessed secret. **Done:** a SigV4 signature not made with the marker is not signed again, the request doesn't go [live test].
- Raw TCP that isn't HTTP / TLS. **Done:** closed if the host isn't `uninspected`. UDP, ICMP and IPv6 are dropped.

## Topological / system decisions

Decisions that were taken and are in the code.

| Decision | Evidence |
|---|---|
| The sandbox gets out only through the proxy. | macvlan internal network, `routes` helper, all TCP routed to the gateway, `ip_forward=0`. The self-test verifies it at each start. |
| No privilege in the sandbox. | `cap_drop: ALL`, `no-new-privileges`, a uid that isn't root. The route setup is in a separate, one-time container. |
| The proxy drops its rights after setup. | `deploy/proxy-entrypoint.sh`: switch to a user without capabilities with `setpriv`. |
| The libraries in the sandbox are told about the proxy CA. Only the proxy verifies the real server. | System store, Java store, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE` and the like (`internal/launch/sandbox.go`). |
| DNS doesn't get out, names are mapped to synthetic addresses. | `internal/sinkhole`, read-only `resolv.conf`. |
| Default allowlist: public package registries. Anthropic hosts are not reached through the gateway. | `deploy/default-policy.json`, `internal/gateway/policy.go`. |
| Loopback, link-local (metadata), the proxy's own addresses and the Docker host are not reached with any policy. A database on the user's computer goes a separate way: only the opened port, only that database's protocol. | `gateway.go`, `databases.go`. |
| The sandbox holds only markers and stand-ins (strict). A known value that comes from it in clear counts as a leak. | `internal/app`. |
| Traffic to the LLM provider is not translated, only the key marker changes. | `internal/vendor`. `internal/llm` was removed (`6bbe0f4`). |
| The real workspace is not mounted into the sandbox. The `.git` in the sandbox is empty; git runs in the proxy. | `compose.go`, `internal/fsproj`, `internal/gitexec`. |
| **D1.** Git remotes are pinned from `.git/config` at start. `remote add` / `set-url` is refused. A push is scanned, a new secret waits for approval. | `docs/git.md`, `live-git`. |
| **D2.** Stand-ins only for the types that a program parses: IP (`198.19.0.0/16`, `2001:db8::/32`), hostname (`h<hex>.redacted.test`), JWT (claims visible), certificate and key. Password and token stay markers; the only exception is Laravel's application key (`base64:` + 32 or 16 bytes): another key of the same length, otherwise Laravel can't encrypt. | `internal/standin`, `live-k8s`, `live-misc`, `tools/live-projects`. |
| **D3.** A certificate and key in the workspace are a stand-in as data only: no trust, not presented as a client certificate. Presentation and upstream CA trust only from mounted files. | `internal/launch/standin_test.go`, `internal/fsproj/standin_test.go`. |
| **D4.** Brokers without approval under narrow rules: an OAuth form field to the host that gave the value; a given JWT to exactly the `aud` host; SigV4 and assertion JWT only with a mounted key and to the provider's hosts; a key STS gives under a mounted key counts as mounted; being mounted is computed again at each start. The rest is approval. | `oauth_test.go`, `audience_test.go`, `sigv4_test.go`, `jwtsign_test.go`, `live-aws`, `live-misc`. |
| **D5.** Streams that can't be inspected (port-forward, gRPC, `kubectl cp`) only to an `uninspected` host. exec and log are always redacted as text. | `internal/egress/upgrade.go`, `ws_test.go`, `h2_test.go`. |
| **D6.** Setup: the store key is in the keychain (macOS), the secret service (Linux) or a 0600 file. Credential files are asked about once, the answer is stored. Images are not published without a separate approval. | `internal/launch/keystore.go`, `autodetect.go`, `live-setup`. |
| **D7.** Platform: macOS and Linux are verified. Windows only over WSL2, to be documented. | `docs/network.md`. There is no WSL2 document yet. |
| **Helm.** The proxy puts the real values inside `helm.sh/release.v1` back on the write path: only to the cluster it came from, after the approval that `helm upgrade` already asks for. A marker that can't be resolved refuses the write instead of spoiling the history. | `internal/egress/kubehelm.go`, `live-k8s`. |
| A marker is resolved only to a bound or approved host. Personal data is never resolved (except the helm release record going back to its own cluster). | `internal/egress/rules.go`, `internal/marker`. |
| Putting back that isn't bound asks for console approval. Putting back inside base64 always does. | `TestKubeBase64MarkerNeedsApprovalNotBinding`. |
| What can't be scanned is refused in strict mode: binary, archive (except a file that everybody gets), unknown encoding, SPDY, YAML Secret. | `internal/egress/response.go`, `publicfile.go`, `kube.go`, `upgrade.go`. |
| Raw TCP and passthrough TLS only with explicit permission per host (`uninspected`). | `gateway.go`. |
| The session doesn't freeze by itself. An alarm is raised, the work goes on. | `internal/alarm`. |
| For databases only the login of the application in the sandbox is done: Postgres, Redis, MySQL/MariaDB. Queries and results are not inspected; the agent's own queries are out of scope. | The user's decision, 2026-12-07. `internal/postgres`, `internal/redis`, `internal/mysql`. |
| In MySQL, when `caching_sha2_password` wants the password itself, the proxy gives it inside TLS, even if the certificate isn't verified; without TLS it doesn't give it. | The user's decision, 2026-12-08. `internal/mysql` `clearTextAllowed`. |
| Plain-word password: outside a secret file, a password that was found by its key name and is made of letters only is, in normal mode, hidden only in its place and matched nowhere else. With `mode: paranoid` it matches everywhere, as before. A word from a secret file (`.env`) and a declared value match everywhere in both modes, but a word, number and short value that only paranoid mode finds is hidden where it stands (2026-12-25), and a word in `.env` that is a language's own word or occurs as a name in the code is hidden only in its place (2026-12-25), and in paranoid mode so is a word that is certainly a name in the project (package, host, file name, object key); stronger evidence wins, whatever order it comes in. | The user's decision, 2026-12-09. `internal/detect/words.go` `plainWord`, `store.Origin.Unmatched`. |
| The Redis password goes in clear on a connection without TLS too (to a bound or approved host): internal Redis servers mostly have no TLS. In Postgres the rule didn't change. | The user's decision, 2026-12-07. `internal/redis`. |
| Only Docker Official Images are pulled. helm, gh and AWS CLI are pinned into the sandbox image with their official checksums. | `deploy/opencode.Dockerfile`. |
| No values and no clear names in logs (hashed host, marker ID). | `gateway.go`, `request.go`; `live-aws` checks the proxy log. |
| Untrusted content (pack, gzip, zip) is opened in a separate subprocess. | `internal/unpack`. |

## Other

- **discover:** `redactproxy discover -workspace . [-kube-context X] [-out file]` finds dotenv files, direnv's `.envrc`, the connection strings in `appsettings*.json` and the Kubernetes Secrets in the given context. It doesn't print the value. **Tied to launch:** launch does the workspace part itself and writes straight into the encrypted store, with `-kube-context` the Kubernetes part too. No clear file is written to disk. `discover` is only for looking at what would be found.
- **declared-file:** a JSON array, at most 1024 values. Exact match, case-sensitive. It can still be given; it is no longer required.
- **Console and approvals:** the launcher stays in the foreground as the console. Commands: `list`, `approve N`, `deny N`, `show N`, `fp N`, `allow HOST[:PORT]`, `resume`. An alarm line never contains the value; it says its type, where it was first found and what was done, it has a number. The same event is printed once, after that it is counted. `show N` shows the value only when asked. A blocked host is one line with its name and real reason; `allow` applies to the running proxy and is remembered in `launch.json` (not written to the policy file). Every new approval request (DB login and git push included) lands on the console as a numbered question: which secret (its name and file in the project, never its value), where to, whether it is known to belong there, what `deny N` and `approve N` do. If the sandbox may have written the name or file, it isn't mentioned in the question. An approval is given to the triple (marker, host, position) and stays in the store; `deny N` holds until the sandbox is closed, it is not asked again, it is counted. The last word counts: an approval is undone with `deny N`, a refusal with `approve N`, `list` shows both. `approve` without a number, `yes`, `y` or Enter decides nothing and says what to type. A signature approval says what it allows. A blocked request doesn't wait, it gets 403. Every alarm and every waiting approval also sends a desktop notification (Linux `notify-send`, macOS `osascript`).
- **Launch order:** saved settings → credential file question → store key → scrub (provider keys, discover values, mounted files, env) → the project's languages and tools → sandbox image layer with the CA (`-sandbox-dockerfile` included) → containers → routes → self-test → console. Any error closes everything.
- **Sandbox base image:** OpenCode, Claude Code, Node, kubectl, python, build-essential, git, openssh-client, ripgrep, curl, jq; helm, gh and AWS CLI v2 pinned. No docker, terraform, az, gcloud and eksctl: `-sandbox-dockerfile` or `-sandbox-base`. The languages the project asks for come on top (`redactproxy-tools` images).
- **Tests:** `make test-linux` passes. The six `make live-*` targets pass, with 2 KNOWN GAP (119 and git outside the workspace). `make e2e` was not run: it pulls the unofficial `rancher/k3s` image and writes over the `redactproxy-proxy:latest` tag. On macOS `fsproj TestRunWatches` (inotify) doesn't pass, `gitexec TestRunCancelledLeavesNoLock` is flaky. Known leaks are recorded in the tests with `testkit.Check`.
- **Unused code:** `internal/llm` and the `scrub` subcommand were removed (`6bbe0f4`). The alarm's freeze path stays, off by default.
- **Outdated documentation:** `docs/opencode.md` "Known limits" still says "no AWS SigV4 and JWT signing", the kubectl section says "no exec plugin", "markers are not format-preserving". The code and live tests show the opposite.

## Live test findings (today's state of the findings of 2026-11-27)

The findings of 2026-11-27 were from trials run by hand in the scratchpad. The checks are now in the repo (`tools/live`), each run generates the fake secrets itself.

**Closed:**

- The `<password>` leak in Maven `settings.xml` (74): XML element text is now redacted (unit test). In the live test the password is also given as declared, so the live test on its own doesn't prove this fix.
- A secret under a neutral JSON key (42, 45): Key Vault `value`, tfstate sensitive outputs and Secrets Manager `SecretString` come as markers [live test].
- The token inside a base64 kubeconfig (41): stays base64, the token inside is a marker, kubectl decodes and uses it [live test]. Flow-style YAML is also in a unit test.
- The `kubectl create secret` protobuf body (23, 25) and the nested `auth` in a pull secret [live test].
- A webhook URL being a single marker, host included, and 404 (88) [live test].
- A learned piece of a JWT spoiling unrelated base64 (41): in a unit test.
- A GUID made of digits only becoming a card marker (41): in a unit test.
- A Helm release being a single marker (29, 31) [live test].
- The headings that were "doesn't work" in the first list: `logs -f`, exec, WebSocket, HTTP/2, AWS SigV4, service account JWT, OAuth renewal, git, certificate stand-ins, mTLS.

**Still open:**

- Hidden internal host with ProxyJump (119): KNOWN GAP [live test].
- A private repo with the image's git outside the workspace (73): the binary reply is refused in strict mode, KNOWN GAP [live test].
- The second pull secret for the same registry being blocked (25): not tried again, there is no live check.
- `kubectl create secret --from-env-file` (24): still not tried.

**New observations:**

- A commit made in a clone inside the workspace is made with the workspace's identity; the clone's own `user.name` setting is overridden.
- `kubectl create secret tls` asks for two separate approvals (certificate and key).
- The `aud` of an Azure Key Vault token is `vault.azure.net`, it doesn't point to a particular vault: one approval for each vault.

**Test conditions:** only official Docker images; kubectl, helm and AWS CLI are copied from the `redactproxy-opencode-base:2.2.7` image. curl is used instead of az, terraform, gcloud and gh. No internet access at run time.

## Open topics

The gaps that block scenarios. No decision is taken here, only the state is written. Details and options are in `docs/open-decisions.md`, in the same order.

- Database authentication: 47-57, 111, 120. The Postgres (54-56, 111), Redis (53, 56) and MySQL/MariaDB (50, 55, 56, 111) login is done; other databases and result redaction are left for later.
- Hidden internal host and ProxyJump: 119.
- Git outside the workspace and binary replies in strict mode: 73, 34 (S3 binary download).
- S3 chunk-signed upload: 34.
- SSO `GetRoleCredentials` and `AssumeRoleWithWebIdentity`: the SSO form of 33-39, approval at each start.
- IPv6 stand-ins can't be connected to: 2.
- The model is not told what the stand-ins are.
- Commit identity in a nested repo: 59, 61.
- Docker in the sandbox: 37, 76-78, 112.
- HMAC signature: 89.
- Tools that aren't in the image and commands that weren't tried: 16, 24, 32, 35, 40-45, 60, 66, 75.
- Windows, rootless Docker, macvlan; publishing a ready image; the k3s image of `make e2e`.
