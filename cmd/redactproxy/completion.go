package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// completionFlags are the flags of the commands a user types; the others
// (scrub, selftest, firewall, routes, unpack, health) run in the containers.
var completionFlags = map[string]string{
	"launch": "-workspace -policy-file -state-dir -proxy-image -agent-base -env-file -ssh-key -mount " +
		"-upstream -upstream-ca-file -allowed-url",
	"login":     "-agent-base",
	"approvals": "-store -store-key-file -container-id",
	"discover":  "-workspace -kube-context -out",
}

// completionCmd prints a completion script: redactproxy completion bash|zsh.
func completionCmd(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "bash" && args[0] != "zsh" {
		return errors.New("usage: completion bash|zsh")
	}
	if args[0] == "zsh" {
		// zsh runs the bash function; compinit must have run first.
		fmt.Fprintln(out, "autoload -U +X bashcompinit && bashcompinit")
	}
	_, err := io.WriteString(out, strings.NewReplacer(
		"@LAUNCH@", completionFlags["launch"],
		"@LOGIN@", completionFlags["login"],
		"@APPROVALS@", completionFlags["approvals"],
		"@DISCOVER@", completionFlags["discover"],
	).Replace(bashCompletion))
	return err
}

const bashCompletion = `# redactproxy completion: eval "$(redactproxy completion bash)"
_redactproxy() {
	local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]} flags=""
	COMPREPLY=()
	if [ "$COMP_CWORD" -eq 1 ]; then
		COMPREPLY=($(compgen -W "launch login approvals discover completion" -- "$cur"))
		return
	fi
	case $prev in
	-workspace|-state-dir)
		COMPREPLY=($(compgen -d -- "$cur"))
		return ;;
	-policy-file|-env-file|-ssh-key|-mount|-upstream-ca-file|-store|-store-key-file|-out)
		COMPREPLY=($(compgen -f -- "$cur"))
		return ;;
	esac
	case ${COMP_WORDS[1]} in
	launch) flags="@LAUNCH@" ;;
	login) flags="@LOGIN@" ;;
	discover) flags="@DISCOVER@" ;;
	approvals)
		flags="@APPROVALS@"
		if [[ $cur != -* ]]; then
			COMPREPLY=($(compgen -W "list approve deny" -- "$cur"))
			return
		fi ;;
	completion)
		COMPREPLY=($(compgen -W "bash zsh" -- "$cur"))
		return ;;
	esac
	COMPREPLY=($(compgen -W "$flags" -- "$cur"))
}
complete -o default -F _redactproxy redactproxy
`
