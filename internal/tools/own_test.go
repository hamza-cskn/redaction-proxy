package tools

import "testing"

// What a user's lines bring isn't brought twice; what they use has to be there.
func TestOwnLines(t *testing.T) {
	for _, c := range []struct {
		of, lines string
		in        bool
	}{
		{"go", "COPY --from=golang:1.27-bookworm /usr/local/go /usr/local/go\nENV PATH=/usr/local/go/bin:$PATH", true},
		{"go", "COPY --from=docker.io/library/golang@sha256:12ab /usr/local/go /usr/local/go", true},
		{"go", "RUN curl -fsSL https://go.dev/dl/go1.26.4.linux-amd64.tar.gz | tar xz -C /usr/local", true},
		{"go", "RUN apt-get update && apt-get install -y --no-install-recommends \\\n    libpq-dev golang-1.24 \\\n    git", true},
		{"go", "RUN go install golang.org/x/tools/gopls@latest", false},
		{"go", "# COPY --from=golang:1.27 /usr/local/go /usr/local/go\nRUN true", false},
		{"rust", "RUN curl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y", true},
		{"rust", "RUN cargo install --locked --root /usr/local sqlx-cli --version 0.8.6", false},
		{"rust", "RUN rustup component add rust-src && rustc --version", false},
		{"php", "COPY --from=php:8.5-cli-bookworm /usr/local /usr/local", true},
		{"php", "RUN pecl install apcu redis && docker-php-ext-enable apcu redis", false},
		{"php", "RUN apt-get install -y php-imagick", false},
		{"java", "COPY --from=maven:3-eclipse-temurin-21 /opt/java/openjdk /opt/java/openjdk", true},
		{"java", "RUN apt-get install -y openjdk-17-jdk-headless", true},
		{"dotnet", "COPY --from=mcr.microsoft.com/dotnet/sdk:10.0 /usr/share/dotnet /usr/share/dotnet", true},
		{"dotnet", "RUN dotnet tool install --tool-path /usr/local/bin dotnet-ef", false},
		{"node", "COPY --from=node:20-slim /usr/local /usr/local", true},
		{"node", "RUN npm install -g nodemon", false},
		{"python", "COPY --from=python:3.13-slim-bookworm /usr/local /usr/local", true},
		{"python", "RUN pip install --break-system-packages python-dotenv", false},
		{"ruby", "RUN gem install ruby-lsp", false},
		{"ruby", "RUN apt-get install -y ruby-full", true},
	} {
		if got := (Need{of: c.of}).In(c.lines); got != c.in {
			t.Errorf("%s in %q: %v", c.of, c.lines, got)
		}
	}
	for _, n := range find(tree{"go.mod": "", "pom.xml": "", "a.csproj": "", "Cargo.toml": "", "Gemfile": "", "mix.exs": "", "composer.json": "", ".python-version": "3.13",
		"CMakeLists.txt": "set(CMAKE_CXX_STANDARD 20)", ".nvmrc": "16", "pubspec.yaml": "", "Project.toml": "", "rebar.config": "", "deno.json": "", "Package.swift": "", "build.sbt": "", "build.zig": "", "gleam.toml": "", "shard.yml": ""}.fs()) {
		if own[n.of] == nil && len(n.Tries[0].Name) > 0 && n.of != "" {
			t.Errorf("%s: nothing says how a user's lines bring it", n.of)
		}
	}
}
