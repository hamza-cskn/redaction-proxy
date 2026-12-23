#!/bin/bash
# run.sh SRCDIR TAG : build, project all repos, planted secrets, compare with today. Restartable.
S=/tmp/claude-0/s/845954175119/scratchpad; M=${MEASURE:-$S/fix/measure}; D=$M/$2
export MEASURE=$M
mkdir -p $D
exec 9> $D/lock   # inherited by every child: no second run while anything of the first is left
flock -n 9 || { echo "a run of $2 is still going (pgrep -af $2)"; exit 1; }
killtree() { local c; kill -STOP $1 2>/dev/null; for c in $(pgrep -P $1); do killtree $c; done; kill -TERM $1 2>/dev/null; kill -CONT $1 2>/dev/null; }
trap 'for c in $(pgrep -P $$); do killtree $c; done; echo "stopped; the same command goes on" >&8; exit 130' INT TERM HUP
step() { "$@" & wait $!; }   # so that the trap runs at once
exec 8>&1   # a step may have its output redirected when the trap runs
free=$(df -Pk $D | awk 'NR==2{print $4}'); [ $free -lt ${MINFREE_KB:-2097152} ] && echo "WARNING: only $((free/1024)) MB free on the disk of $D" >&2
rm -rf $M/tmp/build.*
step $M/build.sh "$1" $D/projscan.new || exit 1
if [ -f $D/projscan ] && ! cmp -s $D/projscan $D/projscan.new; then echo "scanner changed: results of $2 dropped"; rm -rf $D/out $D/kept $D/done $D/rescan.log $D/canary.json; fi
mv $D/projscan.new $D/projscan
s=$(date +%s)
step $M/rescan.sh $D/projscan $2 > $D/rescan.out   # warnings stay on stderr
echo "scan $(( $(date +%s)-s ))s"
step $M/canary.sh $2 || echo "canary failed, see $D/canary.log"
echo "canary $(( $(date +%s)-s ))s"
step python3 -I $M/compare.py $2
echo "all $(( $(date +%s)-s ))s"
