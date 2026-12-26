package tools

import (
	"strings"
	"testing"
)

func TestRust(t *testing.T) {
	check(t, []found{
		{"BurntSushi/ripgrep", tree{"Cargo.toml": "[package]\nname = \"ripgrep\"\nrust-version = \"1.96\"\n"}, "rust:1-slim-bookworm"},
		{"helix-editor/helix", tree{"Cargo.toml": "", "rust-toolchain.toml": "[toolchain]\nchannel = \"1.90.0\"\ncomponents = [\"rustfmt\", \"rust-src\", \"clippy\"]\n"},
			"rust:1.90.0-slim-bookworm | rust:1-slim-bookworm"},
		{"the old form", tree{"Cargo.toml": "", "rust-toolchain": "1.88\n"}, "rust:1.88-slim-bookworm | rust:1-slim-bookworm"},
		{"stable", tree{"Cargo.toml": "", "rust-toolchain.toml": "[toolchain]\nchannel = \"stable\"\n"}, "rust:1-slim-bookworm"},
		{"mise", tree{"Cargo.toml": "", "mise.toml": "[tools]\nrust = \"1.95\"\n"}, "rust:1.95-slim-bookworm | rust:1-slim-bookworm"},
	})
}

func TestRustParts(t *testing.T) {
	for _, c := range []struct{ file, want string }{
		{"[toolchain]\nchannel = \"1.90.0\"\ncomponents = [\"rustfmt\", \"rust-src\", \"clippy\"]\n", "rustup component add clippy rustfmt && rustup component add rust-src && "},
		{"[toolchain]\nchannel = \"nightly-2026-11-05\"\ntargets = [\"wasm32-unknown-unknown\", \"x86_64-apple-darwin; true\"]\n",
			"rustup toolchain install nightly-2026-11-05 --profile minimal --component clippy,rustfmt && rustup default nightly-2026-11-05 && rustup target add wasm32-unknown-unknown && "},
		{"nightly", "rustup toolchain install nightly --profile minimal"},
	} {
		n := find(tree{"Cargo.toml": "", "rust-toolchain.toml": c.file}.fs())[0]
		if got := strings.Join(n.Tries[0].Lines, "\n"); !strings.Contains(got, "RUN "+c.want) {
			t.Errorf("%q: %s", c.file, got)
		}
	}
}
