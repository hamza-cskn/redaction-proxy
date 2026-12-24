package tools

import "regexp"

// own are the ways in which Dockerfile lines that a user wrote bring a
// language. Theirs come last, onto what is there, and two of a language in one
// place would be a broken one. Lines that only use it, as "go install" and
// "pecl install" do, are no such way: they need the one that is brought here.
var own = map[string]*regexp.Regexp{
	"go":      brings(`golang`, `golang(?:-go|-[\d.]+)?`, `go\.dev/dl|golang\.org/dl|go[\d.]+\.linux`),
	"java":    brings(`eclipse-temurin|openjdk|amazoncorretto|maven|gradle|sapmachine|\w*-?graalvm[\w-]*|zulu-openjdk[\w-]*`, `(?:openjdk|temurin|default|java)-[\w.-]*(?:jdk|jre)[\w.-]*`, `sdkman|adoptium`),
	"dotnet":  brings(`dotnet/sdk`, `dotnet-sdk\S*`, `dotnet-install`),
	"rust":    brings(`rust`, `rustc|cargo|rustup`, `rustup\.rs|rustup-init`),
	"ruby":    brings(`ruby`, `ruby(?:-full|[\d.]+)?`, `rbenv|ruby-build|ruby-install|rvm\.io`),
	"elixir":  brings(`elixir|erlang`, `elixir|erlang\S*`, `hex\.pm/installs`),
	"php":     brings(`php|frankenphp`, `php[\d.]*(?:-cli|-fpm)?`, `sury\.org`),
	"python":  brings(`python`, `python3\.\d+\S*`, `pyenv|uv python install|python\.org/ftp`),
	"gcc":     brings(`gcc`, `(?:gcc|g\+\+)-\d+`, `gnu\.org/gnu/gcc`),
	"node":    brings(`node`, `nodejs`, `nodesource|nodejs\.org/dist|nvm-sh|fnm\.vercel`),
	"dart":    brings(`dart|flutter`, `dart`, `flutter\.git`),
	"flutter": brings(`flutter`, `flutter`, `flutter\.git`),
	"julia":   brings(`julia`, `julia`, `julialang`),
	"erlang":  brings(`erlang|elixir`, `erlang\S*`, `rebar3`),
	"deno":    brings(`deno`, `deno`, `deno\.land`),
	"swift":   brings(`swift`, `swift\S*`, `swift\.org`),
	"sbt":     brings(`sbt\S*|scala-sbt`, `sbt`, `scala-sbt`),
	"zig":     brings(`zig`, `zig`, `ziglang`),
	"gleam":   brings(`gleam`, `gleam`, `gleam-lang`),
	"crystal": brings(`crystal`, `crystal`, `crystal-lang`),
}

// brings is an image's files, "install" with a package's name behind it, or
// some other word that says it.
func brings(images, packages, others string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)from=(?:\S*/)?(?:` + images + `)(?:[:@,\s]|$)|\binstall\s(?:[^\n;&|]*\s)?(?:` + packages + `)(?:[=@\s]|$)|` + others)
}

// In reports whether a user's own Dockerfile lines bring the tool.
func (n Need) In(lines string) bool {
	re := own[n.of]
	return re != nil && re.MatchString(commands(lines))
}
