#!/bin/bash
# rescan.sh BIN TAG : project all repos again. Restartable: repos that ended with 0 are skipped.
S=/tmp/claude-0/s/845954175119/scratchpad; M=${MEASURE:-$S/fix/measure}
export BIN=$(realpath "$1") D=$M/$2 S M
mkdir -p $D/out $D/kept $D/tmp $D/done
one() { # repo [-first]
  R=$1; N=${R/\//__}
  [ "$(cat $D/done/$N 2>/dev/null)" = 0 ] && return 0
  [ $(df -Pk $D | awk 'NR==2{print $4}') -lt ${STOPFREE_KB:-0} ] && { echo "STOP: not enough free disk, $R not scanned" | tee -a $D/rescan.log >&2; return 0; }
  rm -rf $D/kept/$N $D/kept/$N.same $D/tmp/$N $D/out/$N.json
  free=$(df -Pk $D | awk 'NR==2{print $4}')
  [ $free -lt ${MINFREE_KB:-2097152} ] && echo "WARNING: only $((free/1024)) MB free before $R" | tee -a $D/rescan.log >&2
  s=$(date +%s)
  (cd / && nice -n 10 timeout ${SCAN_TIMEOUT:-1500} "$BIN" $2 -repo $S/scan/co/$N -name $R -out $D/out/$N.json -tmp $D/tmp/$N -keep $D/kept/$N) > $D/done/$N.log 2>&1; rc=$?
  rm -rf $D/tmp/$N
  # "done" only with a pruned projection: the scanner ends with 0 when it could not move it there
  if [ $rc = 0 ]; then [ -d $D/kept/$N ] || rc=nokept; fi
  [ -d $D/kept/$N ] && { python3 -I $M/prune.py $S/scan/co/$N $D/kept/$N || rc=prune; }
  echo $rc > $D/done/$N
  echo "$R rc=$rc $(( $(date +%s)-s ))s" >> $D/rescan.log
}
export -f one
# these four stopped after the first pass in today's projection (scan/kept/live) too
BIG="Stirling-Tools/Stirling-PDF n8n-io/n8n monicahq/monica hashicorp/terraform-provider-aws"
python3 -I -c 'import json,sys
for r in json.load(open(sys.argv[1])):
    o = sys.argv[3].split()
    if r["repo"] not in sys.argv[2].split() and (not o or r["repo"] in o): print(r["repo"])' $S/verify/tmp/final/repos.json "$BIG" "$ONLY" | xargs -P ${WORKERS:-3} -I{} bash -c 'one "$1"' _ {}
for R in $BIG; do case " ${ONLY:-$BIG} " in *" $R "*) one $R -first;; esac; done
