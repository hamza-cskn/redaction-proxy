#!/bin/sh
# Measures the key rules (internal/detect/measure_test.go): the findings
# per 1000 lines in code without secrets, how often the names found there
# stand elsewhere, and how many of a labelled set of secrets are found.
# Run it before and after a change and compare.
#
#   tools/cl100k/measure.sh DIR [OUT]
#
# DIR holds the corpus: when it is empty or missing, a handful of public
# repositories are cloned into it (shallow; nothing of them is built or
# run). OUT, when given, gets one line per finding, and OUT.missed the
# labelled secrets that were not found.
set -eu

dir=${1:?usage: measure.sh DIR [OUT]}
out=${2:-}
root=$(cd "$(dirname "$0")/../.." && pwd)

mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
if [ -z "$(ls "$dir")" ]; then
	for r in gin-gonic/gin spf13/cobra go-chi/chi django/django pallets/flask psf/requests \
		expressjs/express axios/axios vuejs/core nestjs/nest google/gson apache/commons-lang \
		spring-projects/spring-petclinic sinatra/sinatra jekyll/jekyll heartcombo/devise \
		laravel/framework slimphp/Slim; do
		git clone --quiet --depth 1 "https://github.com/$r.git" "$dir/$(echo "$r" | tr / _)"
	done
fi

cd "$root"
REDACT_CORPUS=$dir REDACT_CORPUS_DUMP=$out REDACT_RECALL=1 REDACT_RECALL_MISSED=${out:+$out.missed} \
	go test ./internal/detect -run 'TestMeasure' -count=1 -v |
	sed -n 's/^ *measure_test.go:[0-9]*: //p'
