#!/bin/bash
# part.sh N OF: the Nth of OF parts of the projects, scanned with the rules of this tree and with
# those of the commit in tools/linescan/base. It prints the files in which they differ, and no line.
set -e
here=$PWD
base=$(cat tools/linescan/base)
git worktree add -q "$RUNNER_TEMP/base" "$base"
mkdir -p "$RUNNER_TEMP/base/tools/linescan" "$RUNNER_TEMP/co"
cp tools/linescan/main.go "$RUNNER_TEMP/base/tools/linescan/"
go build -o "$RUNNER_TEMP/new" ./tools/linescan
(cd "$RUNNER_TEMP/base" && go build -o "$RUNNER_TEMP/old" ./tools/linescan)
cd "$RUNNER_TEMP/co"
# The big ones are spread: the list is dealt out like cards.
awk -v n="$1" -v of="$2" 'NR % of == n' "$here/tools/linescan/projects.tsv" | while IFS=$'\t' read -r name commit; do
  d=${name/\//__}
  git init -q "$d"
  for try in 1 2 3; do
    git -C "$d" fetch -q --depth 1 "https://github.com/$name" "$commit" && break
    sleep 5
  done
  git -C "$d" checkout -q FETCH_HEAD || echo "MISSING $name"
done
for v in old new; do
  s=$(date +%s)
  "$RUNNER_TEMP/$v" "$RUNNER_TEMP/co" "$RUNNER_TEMP/$v.tsv"
  LC_ALL=C sort "$RUNNER_TEMP/$v.tsv" > "$RUNNER_TEMP/$v.s"
  echo "$v: $(wc -l < "$RUNNER_TEMP/$v.s") lines, $(($(date +%s) - s)) s"
done
grep -a 'PANIC\|	ERROR' "$RUNNER_TEMP/new.s" | cut -c1-200 || true
echo "=== files begin ==="
LC_ALL=C comm -3 "$RUNNER_TEMP/new.s" "$RUNNER_TEMP/old.s" | sed 's/^\t//' | cut -f1 | sed 's/:~\?[0-9]*$//' | sort -u
echo "=== files end ==="
