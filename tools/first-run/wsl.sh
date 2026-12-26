#!/bin/bash
# Tries redactproxy in WSL 2, as root of a fresh Ubuntu there:
#
#   wsl -d Ubuntu-24.04 -u root -- bash tools/first-run/wsl.sh user
#   wsl --terminate Ubuntu-24.04
#   wsl -d Ubuntu-24.04 -u root -- bash tools/first-run/wsl.sh DIR...
#
# "user" makes the ordinary user that Ubuntu asks a person for at its first
# start. WSL gives C: to that one, from the next start on.
#
# run.sh goes over the repositories DIR twice, as this user: once in Ubuntu's
# own disk, once on C:, where Windows programs would change them.
# Docker comes from Ubuntu's packages. Docker Desktop, which users have, wants
# a person at the screen and a licence; it runs on the same WSL kernel, so the
# sandbox's network is tried all the same, its file sharing is not.
#
# Before that it tries whether Windows locks and opens the model's key for a
# Linux in here.
#
# bin/redactproxy is the program for Linux, bin/launch.test the launcher's
# tests, both built before.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ "$*" = user ]; then
	useradd -m -s /bin/bash trial
	printf '\n[user]\ndefault=trial\n' >>/etc/wsl.conf
	exit
fi

echo "WSL kernel $(uname -r), C: belongs to $(stat -c %U /mnt/c)"
for m in macvlan dummy; do
	if modprobe "$m"; then echo "$m: there"; else echo "$m: MISSING, the sandbox's network needs it"; fi
done

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -qy docker.io docker-buildx docker-compose-v2
systemctl start docker || service docker start
for _ in $(seq 30); do
	if docker info >/dev/null 2>&1; then break; fi
	sleep 1
done
docker info --format 'Docker {{.ServerVersion}}'

install -m 755 bin/redactproxy /usr/local/bin/redactproxy
usermod -aG docker trial

status=0
echo "== the model's key, locked by Windows"
if runuser -u trial -- env HOME=/home/trial REDACTPROXY_TEST_WINDOWS=1 bin/launch.test -test.v -test.run '^TestWindowsVaultReal$' | tee /tmp/vault.txt &&
	grep -q '^--- PASS: TestWindowsVaultReal' /tmp/vault.txt; then
	echo "it works"
else
	echo "it FAILED"
	status=1
fi
for work in /home/trial/redactproxy-first-run /mnt/c/redactproxy-first-run; do
	echo "== in $work"
	runuser -u trial -- env HOME=/home/trial WORK="$work" GITHUB_STEP_SUMMARY="${GITHUB_STEP_SUMMARY:-}" \
		tools/first-run/run.sh "$@" || status=1
done
exit $status
