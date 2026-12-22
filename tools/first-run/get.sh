#!/bin/sh
# Fetches the two repositories of the first run into the folder $1, each at
# one commit: a small web application in Python, which wants an .env, and a
# command-line tool in JavaScript. Nothing of them is installed or run.
set -eu

get() {
	git init -q "$dir/$1"
	git -C "$dir/$1" fetch -q --depth 1 "https://github.com/$2" "$3"
	git -C "$dir/$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
}

dir=${1:?the folder to put them into}
mkdir -p "$dir"
get webapp rednafi/fastapi-nano 376b40fe86d6bf32bcbb4d59e664b6f61524510c
get clitool typicode/json-server 7c75c9f8b7ddcb96049149f2c96547330d550538
