#!/bin/bash
# fetch.sh RUN DIR: the logs of a run's projects.
export R=repos/hamza-cskn/redaction-proxy
mkdir -p "$2"; cd "$2"
gh api --paginate "$R/actions/runs/$1/jobs?per_page=100" --jq '.jobs[] | select(.status=="completed" and .name!="list" and .name!="table") | "\(.id) \(.name)"' > jobs.txt
xargs -P 10 -L 1 bash -c '[ -s "$1.txt" ] || gh api "$R/actions/jobs/$0/logs" > "$1.txt" 2>/dev/null' < jobs.txt
ls *.txt | grep -vc jobs.txt
