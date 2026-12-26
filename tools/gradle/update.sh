#!/bin/sh
# Imports the SHA-256 of the wrapper jar of every Gradle version, as
# gradle.org publishes it, for internal/fsproj/published.go: by it a
# projection knows a release's gradle-wrapper.jar from any other archive.
#
#   tools/gradle/update.sh           (or: go generate ./internal/fsproj)
#
# Needs network access to services.gradle.org. Appends what is new to
# internal/fsproj/gradle-wrappers.txt; nothing else changes, and nothing
# leaves the list: what was published stays public.
#
# Run it before each release of redactproxy. A list that is behind is safe:
# a jar it doesn't have yet stays out of the projection, like any archive.
# Gradle brings about ten new jars a year. gradle.org publishes none for 3.3
# to 4.0.2: a project with one of these needs a newer wrapper.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
list=$root/internal/fsproj/gradle-wrappers.txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -sSf https://services.gradle.org/versions/all >"$work/all.json"

# One "key" : "value" a line. The newest version comes first there; here a
# jar gets the name of the first version that had it. Nightly builds are
# left out: the next milestone has their jar.
tr ',{}' '\n\n\n' <"$work/all.json" | awk -F'"' -v list="$list" '
	BEGIN { while ((getline line <list) > 0) { split(line, f, " "); known[f[1]] = 1 } }
	$2 == "version" { version = $4 }
	$2 == "wrapperChecksum" && version !~ /[+]/ {
		if (length($4) != 64 || $4 ~ /[^0-9a-f]/ || version !~ /^[0-9][0-9A-Za-z.-]*$/) {
			print "not a checksum of a version: " $0 >"/dev/stderr"
			exit bad = 1
		}
		jar[++n] = $4; of[n] = version
	}
	END {
		if (bad) exit 1
		if (n < 100) { print "gradle.org lists " n+0 " jars: has its format changed?" >"/dev/stderr"; exit 1 }
		for (i = n; i > 0; i--) if (!(jar[i] in known)) { known[jar[i]] = 1; print jar[i] "  " of[i] }
	}' >"$work/new"

cat "$work/new" >>"$list"
echo "$(wc -l <"$work/new" | tr -d ' ') new wrapper jars: $(sed 's/.*  //' "$work/new" | tr '\n' ' ')"
