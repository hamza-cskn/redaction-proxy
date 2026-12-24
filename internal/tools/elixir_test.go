package tools

import "testing"

func TestElixir(t *testing.T) {
	check(t, []found{
		{"elixirschool/school_house", tree{".tool-versions": "erlang 27.3.4.1\nelixir 1.18.4-otp-27\n", "mix.exs": "      elixir: \"~> 1.13\",\n"},
			"elixir:1.18.4-otp-27-slim | elixir:1.18-otp-27-slim"},
		{"hexpm/hexpm", tree{"mix.exs": "      elixir: \"~> 1.20\",\n", "Dockerfile": "ARG ELIXIR_VERSION=1.20.5\nFROM hexpm/elixir:${ELIXIR_VERSION}-erlang-28.5-debian-13 AS build\n"},
			"elixir:1.20.5-otp-27-slim | elixir:1.20-otp-27-slim"},
		{"thechangelog/changelog.com", tree{"mix.exs": "      elixir: \"~> 1.18\",\n"}, "elixir:1.18-otp-27-slim"},
		{"an old one", tree{"mix.exs": "elixir: \"~> 1.15.0\",\n"}, "elixir:1.15-otp-26-slim"},
	})
}
