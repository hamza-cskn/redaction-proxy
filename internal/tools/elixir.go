package tools

import (
	"regexp"
	"slices"
)

var (
	mixRE         = regexp.MustCompile(`(?m)^\s*elixir:\s*"([^"]*)"`)
	elixirImageRE = regexp.MustCompile(`^elixir:(\d+\.\d+(?:\.\d+)?)`)
	elixirArgRE   = regexp.MustCompile(`(?m)^\s*ARG\s+ELIXIR_VERSION=["']?(\d+\.\d+(?:\.\d+)?)`)
)

// Elixir comes with Erlang, which is compiled for one Debian: the newest
// Erlang for this one is 27.
var elixirKnown = []struct {
	v      version
	erlang string
}{
	{ver(1, 17), "27"}, {ver(1, 18), "27"}, {ver(1, 19), "27"}, {ver(1, 20), "27"}, {ver(1, 16), "26"}, {ver(1, 15), "26"}, {ver(1, 14), "26"},
}

// elixir is the version that the project pins, or the oldest with Erlang 27
// that mix.exs allows.
func elixir(p *project) []Need {
	pins := p.pinned("elixir")
	if !p.has("mix.exs") && len(pins) == 0 {
		return nil
	}
	pins = slices.Concat(pins, p.named(patterns{"Dockerfile": elixirArgRE}, 1), p.inBase(elixirImageRE))
	allowed := p.asked(patterns{"mix.exs": mixRE})
	n := Need{MB: 130, of: "elixir"}
	try := func(v version) {
		for _, k := range elixirKnown {
			if !k.v.covers(v) {
				continue
			}
			n.try("Elixir "+v.short(2).String(),
				"COPY --from=elixir:"+v.String()+"-otp-"+k.erlang+"-slim /usr/local /usr/local",
				// Hex and rebar3, or mix would stop and ask for them.
				"ENV LANG=C.UTF-8 MIX_HOME=/opt/mix PATH=$PATH:/opt/mix/escripts",
				"RUN mix local.hex --force && mix local.rebar --force && chmod -R a+rwX /opt/mix && elixir --version")
		}
	}
	for _, at := range pins {
		if at.v.named > 1 && allAllow(allowed, at.v) {
			try(at.v)
			try(at.v.short(2))
			break
		}
	}
	for _, k := range elixirKnown {
		if n.Tries == nil && allAllow(allowed, k.v) {
			try(k.v)
		}
	}
	if n.Tries == nil {
		try(elixirKnown[0].v)
	}
	return []Need{n}
}
