#!/bin/sh
# Installs redactproxy @VERSION@ on macOS or Linux (WSL too): downloads the
# program for this computer, checks it against the checksum below, and puts it
# in a folder of yours. It needs no root and changes nothing else.
#
#   curl -fsSL https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.sh | sh
#
# REDACTPROXY_INSTALL_DIR=/a/folder  where to put it, in place of ~/.local/bin
# REDACTPROXY_FROM=/a/folder         take the archive from there, or from
#                                    another address; its checksum must match
#                                    all the same
#
# A release writes its version and its checksums into this file. The one in
# the repository has none, and installs nothing.
set -eu

version='@VERSION@'
darwin_arm64='@SHA256 redactproxy-darwin-arm64.tar.gz@'
darwin_amd64='@SHA256 redactproxy-darwin-amd64.tar.gz@'
linux_arm64='@SHA256 redactproxy-linux-arm64.tar.gz@'
linux_amd64='@SHA256 redactproxy-linux-amd64.tar.gz@'

repo=https://github.com/hamza-cskn/redaction-proxy

say() { printf '%s\n' "$*"; }

fail() {
	printf '\nNot installed: %s\n' "$1" >&2
	shift
	for line in "$@"; do printf '%s\n' "$line" >&2; done
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

on_path() {
	case ":$PATH:" in
	*":$1:"* | *":$1/:"*) return 0 ;;
	esac
	return 1
}

# The checksum of the archive for this computer goes into sum, its name into
# file.
pick() {
	case $(uname -s) in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	MINGW* | MSYS* | CYGWIN*)
		fail "on Windows redactproxy runs inside WSL." \
			"Open PowerShell and run:" "" \
			"  irm $repo/releases/download/$version/install.ps1 | iex"
		;;
	*) fail "there is no redactproxy for $(uname -s), only for macOS and Linux." ;;
	esac
	arch=$(uname -m)
	# A terminal that runs under Rosetta calls an Apple processor x86_64.
	if [ "$os" = darwin ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || :)" = 1 ]; then
		arch=arm64
	fi
	case $arch in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) fail "there is no redactproxy for this computer's processor ($arch), only for x86-64 and ARM64." ;;
	esac
	file=redactproxy-$os-$arch.tar.gz
	case $os-$arch in
	darwin-arm64) sum=$darwin_arm64 ;;
	darwin-amd64) sum=$darwin_amd64 ;;
	linux-arm64) sum=$linux_arm64 ;;
	linux-amd64) sum=$linux_amd64 ;;
	esac
}

# The folder to install into goes into dir: one the terminal looks in
# already, if there is one that is this user's to write.
place() {
	dir=${REDACTPROXY_INSTALL_DIR:-}
	if [ -z "$dir" ]; then
		[ -n "${HOME:-}" ] || fail "there is no home folder (HOME is empty)." "Say where to put it: REDACTPROXY_INSTALL_DIR=/a/folder"
		dir=$HOME/.local/bin
		for d in "$HOME/.local/bin" "$HOME/bin" /usr/local/bin; do
			if on_path "$d" && [ -d "$d" ] && [ -w "$d" ]; then
				dir=$d
				break
			fi
		done
	fi
	case $dir in
	/*) ;;
	*) dir=$(pwd)/$dir ;;
	esac
	dir=${dir%/}
	if ! mkdir -p "$dir" 2>/dev/null || ! [ -w "$dir" ]; then
		fail "you may not write into $dir." \
			"Take a folder of yours: put REDACTPROXY_INSTALL_DIR=\"\$HOME/bin\" before sh, as in" "" \
			"  curl -fsSL $repo/releases/download/$version/install.sh | REDACTPROXY_INSTALL_DIR=\"\$HOME/bin\" sh"
	fi
}

fetch() {
	from=${REDACTPROXY_FROM:-$repo/releases/download/$version}
	if [ -d "$from" ]; then
		[ -f "$from/$file" ] || fail "$file isn't in $from."
		cp "$from/$file" "$tmp/$file"
		return
	fi
	say "Downloading redactproxy $version for $os/$arch ..."
	quiet=-sS
	[ -t 2 ] && quiet=-#
	# From an https address nothing else is followed.
	only='=http,https'
	case $from in https:*) only='=https' ;; esac
	if have curl; then
		curl -fL --proto "$only" --retry 2 --connect-timeout 20 "$quiet" -o "$tmp/$file" "$from/$file" || unreachable
	elif have wget; then
		wget -q -T 20 -t 3 -O "$tmp/$file" "$from/$file" || unreachable
	else
		fail "it takes curl or wget to download, and neither is here." "On Debian or Ubuntu: sudo apt install curl"
	fi
}

unreachable() {
	fail "the download failed." \
		"  $from/$file" \
		"Is this computer on the internet? Then run this again." \
		"In a company network you may have to name its proxy first: export HTTPS_PROXY=http://..."
}

check() {
	if have sha256sum; then
		got=$(sha256sum <"$tmp/$file")
	elif have shasum; then
		got=$(shasum -a 256 <"$tmp/$file")
	else
		fail "the download can't be checked: neither sha256sum nor shasum is here."
	fi
	got=${got%% *}
	[ "$got" = "$sum" ] || fail "what came is not the file this release was made with, so it was thrown away." \
		"  expected $sum" "  got      $got" \
		"Run this again. If it says so again, don't use the file, and report it: $repo/issues"
}

# What is there already is replaced in one step, and only by a program that
# runs.
put() {
	tar -xzf "$tmp/$file" -C "$tmp" redactproxy
	new=$dir/.redactproxy.$$
	if ! cp "$tmp/redactproxy" "$new" || ! chmod 755 "$new"; then
		fail "it couldn't be written into $dir. Is the disk full?"
	fi
	"$new" version >/dev/null || fail "the program doesn't start on this computer." "Please report it, with the line above: $repo/issues"
	mv -f "$new" "$dir/redactproxy" || fail "$dir/redactproxy couldn't be replaced."
}

# The version of the program that is there, or nothing.
installed() {
	if [ -f "$dir/redactproxy" ] && [ -x "$dir/redactproxy" ]; then
		"$dir/redactproxy" version 2>/dev/null </dev/null | sed -n 's/^redactproxy //p'
	fi
}

# One line that makes the terminal look into dir, now and from now on.
path_line() {
	case $dir in
	"$HOME"/*) in="\$HOME/${dir#"$HOME"/}" ;;
	*) in=$dir ;;
	esac
	line="export PATH=\"$in:\$PATH\""
	case ${SHELL##*/} in
	zsh) say "  echo '$line' >> ~/.zshrc; $line" ;;
	bash)
		rc=.bashrc
		# On macOS a terminal's bash reads this one only.
		[ "$os" = darwin ] && rc=.bash_profile
		say "  echo '$line' >> ~/$rc; $line"
		;;
	fish) say "  fish_add_path \"$in\"" ;;
	*)
		say "  $line"
		say ""
		say "(for this terminal only: put it into your shell's start-up file too)"
		;;
	esac
}

next() {
	SHELL=${SHELL:-sh}
	if ! on_path "$dir"; then
		say ""
		say "One line is left: your terminal doesn't look into that folder yet. Paste this:"
		say ""
		path_line
	else
		first=$(command -v redactproxy || :)
		if [ -n "$first" ] && [ "$first" != "$dir/redactproxy" ]; then
			say ""
			say "Careful: \"redactproxy\" still starts another one, $first. Remove that one."
		fi
	fi
	say ""
	say "Then, in your project's folder:"
	say ""
	say "  redactproxy launch"
	say ""
	say "It needs Docker. \"redactproxy doctor\" says what is missing."
}

main() {
	case $version in
	v*) ;;
	*)
		fail "this copy of install.sh names no release. Take the one of a release:" "" \
			"  curl -fsSL $repo/releases/latest/download/install.sh | sh"
		;;
	esac
	pick
	place
	had=$(installed)
	if [ "$had" = "$version" ]; then
		say "redactproxy $version is installed already: $dir/redactproxy"
		next
		return
	fi
	tmp=$(mktemp -d) || fail "a temporary folder couldn't be made. Is the disk full?"
	new=
	trap 'rm -rf "$tmp"; [ -z "$new" ] || rm -f "$new"' EXIT
	trap 'exit 1' HUP INT TERM
	fetch
	check
	put
	if [ -n "$had" ]; then
		say "redactproxy is now $version (it was $had): $dir/redactproxy"
	else
		say "redactproxy $version is installed: $dir/redactproxy"
	fi
	next
}

# The last line: a download that was cut off runs nothing.
main
