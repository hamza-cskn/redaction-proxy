.PHONY: build test test-linux e2e images image-claude dist live-k8s live-pkg live-misc live-git live-setup live-aws live-pg live-redis live-mysql live-clean

# The launcher makes the proxy's image of itself. So without cgo, since Alpine
# has another C library, and on another system than Linux it carries the
# program for Linux (internal/linuxbuild).
build:
ifneq ($(shell go env GOOS),linux)
	GOOS=linux CGO_ENABLED=0 go build -o internal/linuxbuild/redactproxy-linux ./cmd/redactproxy
	CGO_ENABLED=0 go build -tags release -o bin/redactproxy ./cmd/redactproxy
else
	CGO_ENABLED=0 go build -o bin/redactproxy ./cmd/redactproxy
endif

# internal/gitexec starts git 67,000 times. On GitHub's Mac that takes up to half
# an hour beside the other packages, and go test gives a package ten minutes.
test:
	go test -timeout 60m ./...

# The test suite on Linux, in a container: SO_ORIGINAL_DST and the firewall
# only exist there.
test-linux:
	docker build -q -t redactproxy-test -f deploy/test.Dockerfile deploy
	docker run --rm -v "$$(go env GOMODCACHE)":/go/pkg/mod:ro -v "$$PWD":/src:ro -w /src redactproxy-test go test ./...
	# The firewall test makes three network namespaces: root with NET_ADMIN and
	# SYS_ADMIN.
	docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN -u root -e GOCACHE=/tmp/gocache -v "$$(go env GOMODCACHE)":/go/pkg/mod:ro -v "$$PWD":/src:ro -w /src redactproxy-test go test -count=1 ./internal/firewall/

# The Docker end-to-end test: real images, the launcher, the firewall,
# OpenCode's server in the sandbox. REDACTPROXY_E2E_KEEP=1 leaves the
# containers up. PROXY_IMAGE=other:tag builds and tests the proxy under
# another tag, and leaves redactproxy-proxy:latest as it is.
PROXY_IMAGE ?= redactproxy-proxy:latest

e2e: images
	REDACTPROXY_E2E=1 REDACTPROXY_E2E_PROXY_IMAGE=$(PROXY_IMAGE) go test -count=1 -timeout 30m -run TestEndToEnd -v ./internal/launch/

# The images beforehand, for the end-to-end test and the live harnesses.
# "redactproxy launch" makes what it misses of them by itself.
images:
	docker build -t $(PROXY_IMAGE) .
	docker build -t redactproxy-opencode-base:2.2.7 -f deploy/opencode.Dockerfile deploy

# The sandbox's base image for "redactproxy launch -agent claude", on top
# of OpenCode's (make images): Claude Code and its ACP adapter.
image-claude:
	docker build -t redactproxy-claude-base:0.115.1 -f deploy/claude.Dockerfile deploy

# A release (docs/releasing.md): the program for macOS and Linux, the installers
# and their checksums, into dist/. VERSION is the tag that is checked out.
dist:
	go run ./tools/release $(if $(TRY),-try) $(VERSION)

# Live harnesses (tools/live/README.md): the real launcher, Docker, fake
# upstreams. They need Docker, Go, Python 3 and openssl on the host.
live-k8s live-pkg live-misc live-git live-setup live-aws live-pg live-redis live-mysql:
	PYTHONDONTWRITEBYTECODE=1 python3 tools/live/$(patsubst live-%,%,$@)/run.py

# The images the live harnesses leave behind for the next run.
live-clean:
	-docker rmi rplive-proxy:latest rplive-k8s-sandbox-base:latest rplive-pkg-sandbox-base:latest rplive-misc-sandbox-base:latest rplive-git-sandbox-base:latest rplive-setup-sandbox-base:latest rplive-aws-sandbox-base:latest rplive-pg-sandbox-base:latest rplive-redis-sandbox-base:latest rplive-mysql-sandbox-base:latest
