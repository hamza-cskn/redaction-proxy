#!/bin/bash
# canary.sh TAG : planted secrets with TAG/projscan, for the repos of verify/canary.json that TAG has projected (also a partial run)
S=/tmp/claude-0/s/845954175119/scratchpad; M=${MEASURE:-$S/fix/measure}; D=$M/$1
REPOS=$(python3 -I -c 'import json,sys
for r in sorted(json.load(open(sys.argv[1]))):
    try: ok = open(sys.argv[2] + "/done/" + r.replace("/", "__")).read().strip() == "0"
    except OSError: ok = False
    if ok: print(r)' $S/verify/canary.json $D)
rm -rf $D/canary.json $D/can
[ -z "$REPOS" ] && { echo "canary: no repo done"; exit 0; }   # without names canary_run would pick its own
cd / && MAXS=1e12 PAR=${WORKERS:-3} nice -n 10 python3 -I $M/canary_run.py $D $D/projscan $REPOS > $D/canary.log 2>&1; rc=$?
rm -rf $D/can
exit $rc
