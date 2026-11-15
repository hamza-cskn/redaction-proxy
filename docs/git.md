# Git in the sandbox

The agent's container has no `.git`. It sees an empty read-only directory
there, and `git` is a shim: inside `/workspace` the command goes to the
proxy, which runs the real git on the real repository and returns the
output redacted. Outside `/workspace` the container's own git runs.

The code is in `internal/gitexec`; the allowlist is `policy.go`.

## What works

- Reading: `status`, `diff`, `log`, `show`, `blame`, `ls-files`,
  `merge-base`, `rev-parse`, `remote -v`, `remote get-url`, `config --get`,
  `config --list`.
- Writing `.git` only: `add`, `commit`, `branch`, `tag`, `switch -c`,
  `checkout -b`, `reset` (soft and mixed), `restore --staged`.

## Known limits

- **Tools that read `.git` themselves break.** Anything built on libgit2 or
  its own git implementation finds no repository: cargo (git dependencies,
  `cargo package`), go-git and JGit based tools, IDE git integrations,
  build scripts that read `.git/HEAD`. Only programs that call the `git`
  command work.
- **No working-tree changes through git.** Switching to another revision,
  `checkout -- file`, `restore` of files, `stash`, `merge`, `rebase`,
  `cherry-pick`, `revert`, `reset --hard`, `rm`, `mv` and `clean` are
  refused: git would write unredacted content where the agent reads it.
- **No remotes.** `push`, `fetch`, `pull` and `clone` into the workspace are
  refused.
- **No content search by pattern.** `git grep`, `log -S`, `log -G`,
  `log --grep` and `-L` are refused: a search tells what a hidden value is.
- **No repository or configuration overrides.** `--git-dir`, `--work-tree`,
  and every option that names a file or a program are refused. So is `-c`,
  except for the hardening settings Claude Code puts before each call
  (`hook.*`, `core.hooksPath`, `core.fsmonitor` and a few more): those are
  accepted and dropped, because the proxy sets its own. No setting of the
  agent's reaches git.
- **Hooks don't run**, and commits are not signed.
- **No submodules.** While the index holds a submodule entry, every command
  except unstaging is refused. A repository that uses submodules can't use
  git in the sandbox.
- **Nothing interactive**: no editor, no `add -p`, no `rebase -i`. No stdin.
- **Tracked secret files are read-only for the agent.** It sees a copy with
  markers; git sees the real file.
- **A workspace whose `.git` is a file** (a linked worktree) has no git in
  the sandbox: there is no shim, and the file points at a host path the
  container doesn't have, so the agent's own git finds no repository.
- **No formats that pad or truncate** (`%<`, `%>` in `--format`), and no
  revisions looked up by message text (`:/text`, `rev^{/text}`).
- **Every email in git's output is redacted**, authors' included.
- **Only the workspace's own `.git` is hidden**, not those of repositories
  nested in it.
- **None of the user's own git configuration applies**, only the
  repository's `.git/config`: the proxy's git runs with no global or system
  configuration. So:
  - **Git LFS repositories break.** The proxy has no git-lfs and no
    `filter.lfs` settings, so every file git-lfs checked out on the host is
    modified for the proxy's git, and `add -A` or `commit -a` would commit
    the file itself in place of its pointer.
  - **The global ignore file** (`core.excludesFile`, often
    `~/.config/git/ignore`) is not read: files only it ignores
    (`.DS_Store`, editor files) are untracked in the sandbox, and `add -A`
    adds them.
- **The proxy's git can be older than the host's** (2.49 in the proxy
  image): a repository that uses a newer format extension is refused.
- Output over 16 MiB and binary output are refused.

A refused command exits with 128 and says why; the proxy logs it as
`git refused` with the subcommand's name.
