#!/bin/sh
# Installs redactproxy @VERSION@ on macOS or Linux (WSL too): downloads the
# program for this computer, checks it against the checksum below, and puts it
# in a folder of yours. It needs no root. Where your terminal doesn't look into
# that folder, it asks whether it may add the line to your shell's start-up
# file. Then the program says what else this computer needs. Nothing else is
# changed.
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

# All that the installer itself takes, before it begins.
tools() {
	from=${REDACTPROXY_FROM:-$repo/releases/download/$version}
	lacks=
	packages=
	if ! [ -d "$from" ] && ! have curl && ! have wget; then
		lacks=", curl or wget"
		packages=" curl"
	fi
	for t in tar gzip; do
		have $t || { lacks="$lacks, $t" packages="$packages $t"; }
	done
	have sha256sum || have shasum || { lacks="$lacks, sha256sum" packages="$packages coreutils"; }
	[ -n "$lacks" ] || return 0
	if have apt-get; then
		fail "this computer lacks ${lacks#, }. Run this, then the installer again:" "" "  sudo apt-get install$packages"
	fi
	fail "this computer lacks ${lacks#, }." "Install it with this system's package manager, then run the installer again."
}

fetch() {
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
	else
		wget -q -T 20 -t 3 -O "$tmp/$file" "$from/$file" || unreachable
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
	else
		got=$(shasum -a 256 <"$tmp/$file")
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

# Whether a person is there to answer. The script itself comes in on standard
# input, so they answer on the terminal.
person() { [ -t 1 ] && (: </dev/tty) 2>/dev/null; }

# One line makes the terminal look into dir, from the next window on. It is
# added to the shell's start-up file only if the user says so.
path() {
	case $dir in
	"${HOME:-/}"/*) in="\$HOME/${dir#"$HOME"/}" ;;
	*) in=$dir ;;
	esac
	line="export PATH=\"$in:\$PATH\""
	rc=
	case ${SHELL##*/} in
	zsh) rc=.zshrc ;;
	bash)
		rc=.bashrc
		if [ "$os" = darwin ]; then
			# A terminal's bash on macOS reads the first of these only.
			for rc in .bash_profile .bash_login .profile .bash_profile; do
				[ -f "$HOME/$rc" ] && break
			done
		fi
		;;
	esac
	say ""
	if [ -n "$rc" ] && grep -qxF "$line" "$HOME/$rc" 2>/dev/null; then
		say "A new terminal window finds redactproxy. For this one, paste:"
		say ""
		say "  $line"
		return
	fi
	if [ -n "$rc" ] && person; then
		say "Your terminal doesn't look into that folder yet. This line in ~/$rc changes that:"
		say ""
		say "  $line"
		say ""
		printf 'Add it? [y/N] '
		read -r answer </dev/tty || answer=
		say ""
		case $answer in
		y | Y | yes | YES | Yes)
			if printf '\n%s\n' "$line" >>"$HOME/$rc"; then
				say "It is in ~/$rc now, for each new terminal window. For this one, paste:"
				say ""
				say "  $line"
				return
			fi
			;;
		esac
		say "~/$rc stays as it is. To do it yourself, paste this:"
	else
		say "One line is left: your terminal doesn't look into that folder yet. Paste this:"
	fi
	say ""
	case ${SHELL##*/} in
	zsh | bash) say "  echo '$line' >> ~/$rc; $line" ;;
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
		path
	else
		first=$(command -v redactproxy || :)
		if [ -n "$first" ] && [ "$first" != "$dir/redactproxy" ]; then
			say ""
			say "Careful: \"redactproxy\" still starts another one, $first. Remove that one."
		fi
	fi
	say ""
	say "What it needs on this computer:"
	say ""
	then="Then, in your project's folder:"
	"$dir/redactproxy" doctor -computer </dev/null 2>&1 || then="Do what stands after \"fix:\". $then"
	say ""
	say "$then"
	say ""
	say "  redactproxy"
	case $(uname -r) in
	*[Mm]icrosoft*)
		say ""
		say "Keep the project in this Linux's own folders (cd ~; git clone ...). In one of"
		say "C: your changes reach the agent up to ten seconds late, and what Git for"
		say "Windows checked out shows every file as changed."
		;;
	esac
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
	tools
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
