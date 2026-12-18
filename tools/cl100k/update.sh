#!/bin/sh
# Imports the cl100k_base vocabulary that internal/detect counts tokens
# with (tokens.go), from Betterleaks, which ships it gzipped. The
# vocabulary is OpenAI's (tiktoken, MIT); Betterleaks is MIT-licensed, and
# its license is copied beside the vocabulary.
#
#   tools/cl100k/update.sh [REF]     (a Betterleaks tag or branch; default main)
#
# Needs network access to github.com. Writes
# internal/detect/cl100k/{cl100k_base.tiktoken.gz,LICENSE.betterleaks,LICENSE.tiktoken};
# nothing else changes. The commit named in internal/detect/cl100k/NOTICE
# is kept by hand.
set -eu

ref=${1:-main}
# The SHA-256 of the unpacked vocabulary, as tiktoken pins it
# (tiktoken_ext/openai_public.py, expected_hash of cl100k_base).
want=223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git clone --quiet --depth 1 --branch "$ref" https://github.com/betterleaks/betterleaks.git "$work/src"
gz=$work/src/internal/tokenizer/assets/cl100k_base.tiktoken.gz
got=$(gunzip -c "$gz" | shasum -a 256 | cut -d' ' -f1)
test "$got" = "$want" || { echo "cl100k_base has SHA-256 $got, want $want" >&2; exit 1; }

mkdir -p "$root/internal/detect/cl100k"
cat "$gz" >"$root/internal/detect/cl100k/cl100k_base.tiktoken.gz"
cat "$work/src/LICENSE" >"$root/internal/detect/cl100k/LICENSE.betterleaks"
curl -sSf https://raw.githubusercontent.com/openai/tiktoken/main/LICENSE >"$root/internal/detect/cl100k/LICENSE.tiktoken"
echo "imported cl100k_base from betterleaks $(git -C "$work/src" rev-parse --short HEAD)"
