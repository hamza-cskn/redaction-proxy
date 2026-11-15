.PHONY: build test test-linux e2e e2e-services images secrets up up-real down logs try demo agent

build:
	go build -o bin/redactproxy ./cmd/redactproxy

test:
	go test ./...

# The test suite on Linux, in a container: SO_ORIGINAL_DST and the firewall
# only exist there.
test-linux:
	docker build -q -t redactproxy-test -f deploy/test.Dockerfile deploy
	docker run --rm -v "$$(go env GOMODCACHE)":/go/pkg/mod:ro -v "$$PWD":/src:ro -w /src redactproxy-test go test ./...
	# The firewall test changes the container's own network namespace and
	# makes two more: root with NET_ADMIN and SYS_ADMIN, in a throwaway
	# container.
	docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN -u root -e GOCACHE=/tmp/gocache -v "$$(go env GOMODCACHE)":/go/pkg/mod:ro -v "$$PWD":/src:ro -w /src redactproxy-test go test -count=1 ./internal/firewall/

# The Docker end-to-end test: real images, the launcher, the firewall, the
# self-test. REDACTPROXY_E2E_KEEP=1 leaves the containers up;
# REDACTPROXY_E2E_AGENT_BASE=redactproxy-agent-base:latest runs it with
# Claude Code (make images first).
e2e:
	REDACTPROXY_E2E=1 go test -count=1 -timeout 25m -run TestEndToEnd -v ./internal/launch/

# Services the agent reaches with credentials it holds as markers: a
# Grafana, Meilisearch, PostgreSQL, MongoDB and SQL Server. Uses local images
# only and skips when one is missing.
e2e-services:
	REDACTPROXY_E2E=1 go test -count=1 -timeout 20m -run TestServices -v ./internal/launch/

# The images "redactproxy launch" uses by default.
images:
	docker build -t redactproxy-proxy:latest .
	docker build -t redactproxy-agent-base:latest -f deploy/agent.Dockerfile deploy

# Creates test secrets once; never overwrites existing ones.
secrets:
	@mkdir -p secrets
	@test -f secrets/store.key || openssl rand -hex 32 > secrets/store.key

# Proxy + mock upstream (prints what would reach Anthropic).
up: secrets
	docker compose up --build

# Proxy + real Anthropic API (Claude Code's own login is forwarded).
up-real: secrets
	UPSTREAM=https://api.anthropic.com docker compose up --build

down:
	docker compose down

logs:
	docker compose logs -f

# Sends a request with fake secrets; check the mock's output.
try:
	curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/v1/messages \
	  -H 'content-type: application/json' \
	  -d '{"model":"x","max_tokens":10,"messages":[{"role":"user","content":"ip 10.0.3.7 token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789 db postgres://admin:S3cretPassw0rd!@db:5432/prod"}]}'

# Demo workspace with fake secrets for the agent to read.
demo:
	@mkdir -p demo
	@test -f demo/.env || printf '%s\n' \
	  'DATABASE_URL=postgres://admin:S3cretPassw0rd!@10.0.3.7:5432/prod' \
	  'STRIPE_KEY=sk_live_51HxTestTestTestTestTestTest00' \
	  'GITHUB_TOKEN=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789' > demo/.env

# Claude Code in a container, talking only to the proxy. Run "make up" or
# "make up-real" in another terminal first.
agent: demo
	docker compose --profile agent run --rm --build --no-deps agent
