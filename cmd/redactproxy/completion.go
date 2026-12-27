package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// completionFlags are the flags of each subcommand, and under "" those of
// the proxy itself (no subcommand). launch, stop, reset, approvals, discover,
// audit and completion are what a user types, acp what an editor starts; the others
// run in the containers.
var completionFlags = map[string]string{
	"": "-listen -dns-listen -gateway-listen -policy-file -ca-file -ca-cert-out -vendor-keys-file -vendor-upstream " +
		"-store -store-key-file -container-id -declared-file -declared-domains -project-names -ssh-agent-socket -ssh-key-file " +
		"-debug-vendor -ready-file -upstream-ca-file -network-proxy-file -network-ca-file -host-listen -console-token-file -ui-password-file " +
		"-sandbox-url -sandbox-password-file -host-workspace -acp-bridge -acp-password-file -workspace-real -projection -dir -let-file -kube-api-host " +
		"-git-listen -git-worktree -git-user-name -git-user-email -git-known-hosts -databases-socket -databases-host -published-port",
	"launch": "-workspace -policy-file -paranoid -proxied -state-dir -proxy-image -sandbox-base -env-file -port -mount -ssh-key " +
		"-ssh-known-hosts -upstream-ca-file -declared-file -allowed-url -env -declared-domains -kube-context " +
		"-sandbox-dockerfile -no-tools -sandbox-memory -forget -any-folder -no-window -home-credentials -agent",
	"acp":        "-workspace -state-dir",
	"acp-bridge": "-listen -one",
	"stop":       "-workspace",
	"reset":      "-workspace -state-dir -yes -forget",
	"setup":      "-workspace -state-dir -show",
	"key":        "",
	"approvals":  "-store -store-key-file -container-id",
	"discover":   "-workspace -kube-context -out",
	"completion": "",
	"version":    "",
	"doctor":     "-workspace -state-dir -computer",
	"audit":      "-n -verify -state-dir",
	"tui":        "-workspace -state-dir -host -hold",
	"selftest":   "-allowed-url -bridge",
	"databases":  "",
	"reach":      "-network-ca-file -network-proxy-file",
	"firewall":   "-service -port -dns-port -gateway-port -host-port",
	"routes":     "-proxy",
	"unpack":     "",
	"health":     "",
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
	var cmds []string
	for cmd := range completionFlags {
		if cmd != "" {
			cmds = append(cmds, cmd)
		}
	}
	slices.Sort(cmds)
	var cases strings.Builder
	for _, cmd := range cmds {
		fmt.Fprintf(&cases, "\t%s) flags=\"%s\" ;;\n", cmd, completionFlags[cmd])
	}
	_, err := io.WriteString(out, strings.NewReplacer(
		"@COMMANDS@", strings.Join(cmds, " "),
		"@PROXY@", completionFlags[""],
		"@CASES@", cases.String(),
	).Replace(bashCompletion))
	return err
}

const bashCompletion = `# redactproxy completion: eval "$(redactproxy completion bash)"
_redactproxy() {
	local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]} flags=""
	COMPREPLY=()
	case $prev in
	-workspace|-state-dir|-workspace-real|-projection|-host-workspace)
		COMPREPLY=($(compgen -d -- "$cur"))
		return ;;
	-policy-file|-env-file|-sandbox-dockerfile|-ssh-key|-ssh-key-file|-ssh-known-hosts|-mount|-upstream-ca-file|-network-proxy-file|-network-ca-file|-declared-file|-store|-store-key-file|-out|-ca-file|-ca-cert-out|-vendor-keys-file|-ready-file|-console-token-file|-ui-password-file|-acp-password-file|-sandbox-password-file|-ssh-agent-socket|-databases-socket)
		COMPREPLY=($(compgen -f -- "$cur"))
		return ;;
	esac
	if [ "$COMP_CWORD" -eq 1 ] && [[ $cur != -* ]]; then
		COMPREPLY=($(compgen -W "@COMMANDS@" -- "$cur"))
		return
	fi
	case ${COMP_WORDS[1]} in
	-*) flags="@PROXY@" ;;
@CASES@	esac
	if [[ $cur != -* ]]; then
		case ${COMP_WORDS[1]} in
		approvals) COMPREPLY=($(compgen -W "list approve deny" -- "$cur")); return ;;
		completion) COMPREPLY=($(compgen -W "bash zsh" -- "$cur")); return ;;
		unpack) COMPREPLY=($(compgen -W "gitpack gzip zip" -- "$cur")); return ;;
		esac
	fi
	COMPREPLY=($(compgen -W "$flags" -- "$cur"))
}
complete -o default -F _redactproxy redactproxy
`
