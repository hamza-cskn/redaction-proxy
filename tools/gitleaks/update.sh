#!/bin/sh
# Imports gitleaks' rules as data, with each rule's own test cases (§10.2,
# §13). gitleaks is MIT-licensed; its license is copied beside the rules.
#
#   tools/gitleaks/update.sh v8.30.1
#
# Needs network access to the Go module proxy. Writes
# internal/detect/gitleaks/{rules.json,LICENSE} and
# internal/detect/testdata/gitleaks-cases.json; nothing else changes.
set -eu

version=${1:?usage: update.sh VERSION (e.g. v8.30.1)}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

dir=$(cd "$work" && go mod download -json "github.com/zricethezav/gitleaks/v8@$version" |
	sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')
test -n "$dir" || { echo "download failed" >&2; exit 1; }
cp -R "$dir" "$work/src"
chmod -R u+w "$work/src"

# gitleaks' rule constructors check their test cases with its detector;
# the replacement records them instead.
cp "$here/validate.go.in" "$work/src/cmd/generate/config/utils/validate.go"

# The exporter, with gitleaks' own rule list.
mkdir "$work/src/cmd/export"
awk '/configRules := \[\]\*config\.Rule\{/ { on = 1; next } on && /^\t\}$/ { exit } on' \
	"$work/src/cmd/generate/config/main.go" >"$work/list"
test -s "$work/list" || { echo "rule list not found in gitleaks' generator" >&2; exit 1; }
awk -v list="$work/list" '/\/\/ RULES/ { while ((getline l < list) > 0) print l; next } { print }' \
	"$here/export.go.in" >"$work/src/cmd/export/main.go"

mkdir -p "$root/internal/detect/gitleaks" "$root/internal/detect/testdata"
(cd "$work/src" && go run ./cmd/export "$version" \
	"$root/internal/detect/gitleaks/rules.json" "$root/internal/detect/testdata/gitleaks-cases.json")
cat "$dir/LICENSE" >"$root/internal/detect/gitleaks/LICENSE"
echo "imported gitleaks $version"
