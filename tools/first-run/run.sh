#!/bin/sh
# Starts redactproxy on repositories as a user does, and says what held and
# how long each step took. CI runs it on Linux, macOS and Windows (WSL); on a
# computer of your own:
#
#   tools/first-run/run.sh DIR...
#
# Each DIR is copied first, into a folder that is removed at the end, so
# nothing of yours is written to. The copy gets an invented password in its
# .env. For every repository it looks whether
#   - the sandbox comes up, and what it sees in place of the password; the
#     first start on a computer makes the images, which takes minutes
#   - a change of yours reaches it, and one of the sandbox's reaches you
#   - a package registry answers in there
#   - in WSL: a program of Windows', which starts outside, doesn't in there
#   - a closed console leaves nothing running
#
# REDACTPROXY=/a/program  the program, in place of the one in PATH
# LAUNCH="-port 7177"     flags for "redactproxy launch"
# WORK=/a/folder          where the copies go (default: in your home)
# OFFLINE=1               this computer has no internet: no registry is asked
#
# It needs Docker. It asks no model anything.
set -eu

bin=${REDACTPROXY:-redactproxy}
work=${WORK:-$HOME/redactproxy-first-run}
own=$(mktemp -d) # this script's own files; C: takes no pipe
table=$own/table
failed=
pid=

say() { printf '%s\n' "$*"; }
now() { date +%s; }

row() {
	say "| $1 | $2 | $3 |" >>"$table"
	say "$1: $2: $3"
}
wrong() {
	failed=1
	row "$1" "$2" "**$3**"
}

# within SECONDS COMMAND... repeats the command until it succeeds, and puts
# the seconds that took into took.
within() {
	limit=$1 from=$(now)
	shift
	while ! "$@" >/dev/null 2>&1; do
		took=$(($(now) - from))
		[ "$took" -lt "$limit" ] || return 1
		sleep 0.3
	done
	took=$(($(now) - from))
}

# write FILE TEXT is you, saving a file in your editor. On C: that is a
# Windows program: Linux isn't told of what it writes.
write() {
	case $1 in
	/mnt/[a-z]/*) cmd.exe /c "echo $2> $(wslpath -w "$1")" ;;
	*) say "$2" >"$1" ;;
	esac
}

inside() { docker exec "$box" "$@"; }
sees() { [ "$(inside cat "/workspace/$1" | tr -d '\r')" = "$2" ]; }
have() { [ "$(cat "$1")" = "$2" ]; }
is_ready() { grep -qi '^ready' "$log" || ! kill -0 "$pid"; }
is_over() { ! kill -0 "$pid"; }
no_box() { [ -z "$(docker ps -q --filter "id=$box")" ]; }

stop() {
	[ -z "$pid" ] || kill -TERM "$pid" 2>/dev/null || :
	pid=
}
clean() {
	stop
	rm -rf "$work" "$own"
}
trap clean EXIT
trap 'exit 1' HUP INT TERM

try() {
	name=$(basename "$1")
	dir=$work/$name
	log=$own/$name.log
	mkdir -p "$work"
	cp -R "$1" "$dir"
	password=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
	printf '\nDB_USER=shop\nDB_PASSWORD=%s\n' "$password" >>"$dir/.env"

	# Its console reads what is typed; the open pipe is a user who types
	# nothing.
	mkfifo "$own/typed"
	# shellcheck disable=SC2086
	(cd "$dir" && exec "$bin" launch ${LAUNCH:-}) <"$own/typed" >"$log" 2>&1 &
	pid=$!
	exec 3>"$own/typed"
	rm "$own/typed"
	# The images are made here. It takes a minute or two, but on GitHub's Mac,
	# whose Docker is in a virtual machine inside one, half an hour and more.
	if ! within 3000 is_ready || ! kill -0 "$pid" 2>/dev/null; then
		wrong "$name" "the sandbox comes up" "no"
		sed 's/^/    /' "$log"
		whole=$(sed -n 's/.*everything it said: //p' "$log") # reset takes that away
		[ ! -f "$whole" ] || sed 's/^/    | /' "$whole"
		exec 3>&-
		stop
		yes | "$bin" reset -workspace "$dir" >/dev/null || :
		return
	fi
	row "$name" "the sandbox comes up" "$took s"
	box=$(docker ps -q --filter label=com.docker.compose.service=sandbox | head -n 1)

	env=$(inside cat /workspace/.env)
	case $env in
	*"$password"*) wrong "$name" "the password in .env" "the sandbox sees it" ;;
	*DB_PASSWORD=__redacted_*) row "$name" "the password in .env" "hidden" ;;
	*) wrong "$name" "the password in .env" "no marker in its place" ;;
	esac

	worst=0
	for text in first second third; do
		if ! write "$dir/first-run-note.txt" "$text" || ! within 60 sees first-run-note.txt "$text"; then
			worst=
			break
		fi
		[ "$took" -le "$worst" ] || worst=$took
		sleep 1
	done
	if [ -n "$worst" ]; then
		row "$name" "your change reaches the sandbox" "after $worst s at most"
	else
		wrong "$name" "your change reaches the sandbox" "not in 60 s"
	fi
	inside sh -c 'echo "the sandbox" >/workspace/first-run-answer.txt'
	if within 60 have "$dir/first-run-answer.txt" "the sandbox"; then
		row "$name" "the sandbox's change reaches you" "after $took s"
	else
		wrong "$name" "the sandbox's change reaches you" "not in 60 s"
	fi

	if [ -z "${OFFLINE:-}" ]; then
		if inside curl -fsS -m 30 -o /dev/null https://registry.npmjs.org/is-odd; then
			row "$name" "the npm registry answers in the sandbox" "yes"
		else
			wrong "$name" "the npm registry answers in the sandbox" "no"
		fi
	fi

	# Who can start powershell.exe can have Windows open the model's key.
	case $(uname -r) in
	*[Mm]icrosoft*)
		win=/mnt/c/Windows/System32/whoami.exe
		if [ -z "$("$win" 2>/dev/null)" ]; then
			wrong "$name" "a program of Windows' starts outside the sandbox" "no, so nothing is known of the inside"
		elif [ -n "$(docker exec -i "$box" sh -c 'cat >/tmp/w.exe && chmod +x /tmp/w.exe && /tmp/w.exe 2>/dev/null' <"$win")" ]; then
			wrong "$name" "a program of Windows' starts in the sandbox" "yes"
		else
			row "$name" "a program of Windows' starts in the sandbox" "no"
		fi
		;;
	esac

	# A closed window.
	kill -HUP "$pid"
	if within 60 is_over && within 10 no_box; then
		row "$name" "a closed console leaves nothing running" "yes"
	else
		wrong "$name" "a closed console leaves nothing running" "the sandbox is still up"
	fi
	pid=
	exec 3>&-
	yes | "$bin" reset -workspace "$dir" >/dev/null || wrong "$name" "reset" "failed"
}

[ $# -gt 0 ] || {
	say "usage: $0 DIR..." >&2
	exit 2
}
if [ -e "$work" ]; then
	say "$work is there already; give another folder with WORK=" >&2
	work=$(mktemp -d) # what is there is not this script's to remove
	exit 2
fi
command -v "$bin" >/dev/null || {
	say "$bin isn't in PATH; name it with REDACTPROXY=" >&2
	exit 2
}
# A model key only has to be there: nothing is asked of a model.
[ -n "${ANTHROPIC_API_KEY:-}" ] || ANTHROPIC_API_KEY=invented-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
export ANTHROPIC_API_KEY

for d in "$@"; do try "$(cd "$d" && pwd)"; done

{
	say "### $(uname -s) $(uname -m), in $(dirname "$work")"
	say ""
	say "| Repository | | |"
	say "|---|---|---|"
	cat "$table"
} >"$own/summary.md"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || cat "$own/summary.md" >>"$GITHUB_STEP_SUMMARY"
[ -z "$failed" ]
