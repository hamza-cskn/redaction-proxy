package tools

import "strings"

// others are languages of which the newest version does for every project, by
// the file in the root that tells of them.
var others = []struct {
	file, name string
	mb         int
	lines      []string
}{
	{"pubspec.yaml", "Dart", 270, []string{
		"COPY --from=dart:3 /usr/lib/dart /usr/lib/dart",
		"ENV PATH=/usr/lib/dart/bin:$PATH:" + home + "/.pub-cache/bin",
		"RUN dart --version"}},
	{"Project.toml", "Julia", 290, []string{
		"COPY --from=julia:1-bookworm /usr/local/julia /usr/local/julia",
		"ENV PATH=/usr/local/julia/bin:$PATH",
		"RUN julia --version"}},
	{"rebar.config", "Erlang", 80, []string{
		"COPY --from=erlang:27-slim /usr/local /usr/local",
		"RUN rebar3 --version"}},
	{"deno.json", "Deno", 45, []string{"RUN npm install -g deno@2.9.10 && deno --version"}},
	{"deno.jsonc", "Deno", 45, []string{"RUN npm install -g deno@2.9.10 && deno --version"}},
	// There is no image of them by Docker or their makers whose files could
	// be taken over.
	{"Package.swift", "Swift", 0, nil},
	{"build.sbt", "sbt", 0, nil},
	{"build.zig", "Zig", 0, nil},
	{"gleam.toml", "Gleam", 0, nil},
	{"shard.yml", "Crystal", 0, nil},
}

func other(p *project) []Need {
	var ns []Need
	for _, o := range others {
		text, ok := p.at(".", o.file)
		if _, npm := p.at(".", "package.json"); !ok || o.name == "Deno" && npm { // it is for the package's readers there
			continue
		}
		if o.name == "Erlang" && p.has("mix.exs") {
			continue // comes with Elixir
		}
		n := Need{MB: o.mb, of: strings.ToLower(o.name)}
		if o.name == "Dart" && strings.Contains(text, "sdk: flutter") {
			o.name, o.lines, n.MB = "Flutter", nil, 0
		}
		n.try(o.name, o.lines...)
		ns = append(ns, n)
	}
	return ns
}
