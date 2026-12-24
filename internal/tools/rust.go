package tools

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var nightlyRE = regexp.MustCompile(`^nightly-(\d{4})-(\d{2})-(\d{2})$`)

// The parts of a toolchain that rust-toolchain.toml can ask for, as far as
// they are brought: the image has the compiler and cargo.
var (
	rustParts   = []string{"rust-src", "rust-analyzer", "llvm-tools"}
	rustTargets = []string{"wasm32-unknown-unknown", "wasm32-wasip1", "wasm32-wasip2", "x86_64-unknown-linux-musl",
		"aarch64-unknown-linux-musl", "thumbv6m-none-eabi", "thumbv7em-none-eabihf", "riscv32imc-unknown-none-elf"}
)

// rust is the toolchain that a file pins, or the newest: Rust compiles what it
// compiled before, and the oldest that a crate allows is for its users.
func rust(p *project) *Need {
	if !p.has("Cargo.toml") && len(p.pinned("rust")) == 0 {
		return nil
	}
	channel, more := p.toolchain()
	add := "rustup component add clippy rustfmt"
	n := &Need{MB: 330, of: "rust"}
	name, images := "Rust", []string{"rust:1-slim-bookworm"}
	if v, ok := parseVersion(channel); ok && v.named > 1 {
		name = "Rust " + v.short(2).String()
		images = []string{"rust:" + v.String() + "-slim-bookworm", images[0]}
	} else if m := nightlyRE.FindStringSubmatch(channel); m != nil {
		name, add = "nightly Rust", rustInstall(fmt.Sprintf("nightly-%s-%s-%s", m[1], m[2], m[3]))
	} else if channel == "nightly" || channel == "beta" {
		name, add = channel+" Rust", rustInstall(channel)
	}
	link := `rustup toolchain link sandbox "$(rustc --print sysroot)"`
	for _, image := range images {
		// The parts come from Rust's own server. Without it there is the
		// compiler all the same.
		for _, run := range []string{add + more + " && " + link + " && cargo clippy --version", link + " && cargo --version"} {
			n.try(name,
				"COPY --from="+image+" /usr/local/rustup /usr/local/rustup",
				"COPY --from="+image+" /usr/local/cargo/bin /usr/local/cargo/bin",
				"ENV RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH:"+home+"/.cargo/bin",
				"RUN "+run,
				// The name says it for every project: rustup fetches the
				// toolchain that rust-toolchain.toml names, "stable" too,
				// unless one is named that is there.
				"ENV RUSTUP_TOOLCHAIN=sandbox")
		}
		name = "Rust"
	}
	return n
}

func rustInstall(toolchain string) string {
	return "rustup toolchain install " + toolchain + " --profile minimal --component clippy,rustfmt && rustup default " + toolchain
}

// toolchain is the channel that the project pins, and the commands for the
// parts it asks for.
func (p *project) toolchain() (channel, more string) {
	for _, f := range p.all("rust-toolchain.toml", "rust-toolchain") {
		channel = tomlValue(f.text, "toolchain", "channel")
		if channel == "" { // the old form: a line with the name
			channel = strings.TrimSpace(f.text)
		}
		asked := func(key string, known []string) (some []string) {
			for _, e := range toml(f.text) {
				if e.table == "toolchain" && e.key == key {
					for _, k := range known {
						if slices.Contains(stringsOf(e.value), k) || slices.Contains(stringsOf(e.value), k+"-preview") {
							some = append(some, k)
						}
					}
				}
			}
			return some
		}
		if some := asked("components", rustParts); some != nil {
			more += " && rustup component add " + strings.Join(some, " ")
		}
		if some := asked("targets", rustTargets); some != nil {
			more += " && rustup target add " + strings.Join(some, " ")
		}
		return channel, more
	}
	if pins := p.pinned("rust"); len(pins) > 0 {
		return pins[0].v.String(), ""
	}
	return "", ""
}
