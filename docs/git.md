# Git in the sandbox

The sandbox has no `.git`: the real one is never projected. `git` there is a
shim: inside `/workspace` the command goes to the proxy, which runs the real
git on the real repository and returns the output redacted. Outside
`/workspace` the sandbox image's own git runs (a clone in `/tmp`).

The sandbox reads a projection of the working tree, so the proxy brings the
two in step before and after each command:

- **Before:** what the sandbox wrote goes to the real files, markers back
  to their values where the file holds them. Git then sees the real files:
  a commit holds real values, never a marker for a value the file held.
- **After:** what git wrote (another branch's files, a merge, a restored
  file) is projected again, redacted like any file, secrets that only the
  history held included.

So `git log -p -- .env` shows markers, the same ones the file shows, and a
commit made in the sandbox is an ordinary commit on the host, by the host's
`user.name` and `user.email`.

The launcher turns this on when the workspace's `.git` is a directory. The
code is in `internal/gitexec`; the allowlist is `policy.go`.

## What works

- Reading: `status`, `diff`, `log`, `show`, `blame`, `ls-files`,
  `merge-base`, `rev-parse`, `remote -v`, `remote get-url`, `config --get`,
  `config --list`.
- Writing `.git`: `add`, `commit`, `branch`, `tag`, `reset`,
  `restore --staged`.
- Writing the working tree: `checkout` and `switch` to any revision,
  `checkout -- file`, `restore`, `reset --hard`, `stash` (push, pop, apply,
  list, show, drop, clear), `merge`, `rebase`, `cherry-pick`, `revert`
  (each with `--continue`, `--abort`), `rm`, `mv`, `clean -fd`.

A conflict is resolved as on the host: git writes its conflict markers into
the real file, the sandbox sees them (redacted), edits, and runs `git add`
and `--continue`.

## Known limits

- **Tools that read `.git` themselves break.** Anything built on libgit2 or
  its own git implementation finds no repository: cargo (git dependencies,
  `cargo package`), go-git and JGit based tools, IDE git integrations,
  build scripts that read `.git/HEAD`. Only programs that call the `git`
  command work.
- **No remotes yet.** `push`, `fetch`, `pull`, `clone` into the workspace
  and changing remotes are refused. You push on the host.
- **Ignored files are out of git's reach.** `clean -x`, `clean -X` and
  `stash -a` are refused: git keeps no copy of what it deletes, and most
  ignored files are ones the sandbox never saw. `add -f` of an ignored
  secret file (`.env`, a key) is refused: its values would be in the
  history.
- **What git deletes is gone**, as on the host: `clean`, `reset --hard`,
  `checkout -- file` don't go through the proxy's trash.
- **A file or directory whose name is redacted** can't be named to git: the
  sandbox knows it by its marker, git by its real name. `add -A` and
  `commit -a` take it along.
- **A directory with no file in it** is not in the real workspace: run git
  one level up.
- **Both sides changed a file** between two commands (you on the host, the
  agent in the sandbox): the real one is kept, as without git; the
  sandbox's is in the state directory.
- **No content search by pattern.** `git grep`, `log -S`, `log -G`,
  `log --grep` and `-L` are refused: a search tells what a hidden value is.
- **No repository or configuration overrides.** `--git-dir`, `--work-tree`,
  and every option that names a file or a program are refused. So is `-c`,
  except for the hardening settings Claude Code puts before each call
  (`hook.*`, `core.hooksPath`, `core.fsmonitor` and a few more): those are
  accepted and dropped, because the proxy sets its own. No setting of the
  agent's reaches git.
- **Hooks don't run**, commits are not signed and signatures are not
  checked. The file system monitor, pager and editor of the repository's
  configuration are not used.
- **A repository whose configuration includes a file of the workspace**
  (`include.path = ../.gitconfig`, `includeIf` too, whether its condition
  holds or not) has no git in the sandbox: the agent writes that file, and
  with it could name a program for the proxy to run. Every command is
  refused and says which file. The same when `.git/config` itself sets a
  filter (`filter.<name>.clean`, `smudge`, `process`), a diff program
  (`diff.external`, `diff.<name>.command`, `textconv`), a merge driver
  (`merge.<name>.driver`) or a configured hook (`hook.<name>.command`):
  `.gitattributes` picks the files, the program runs in the workspace, and
  what it reads there is the agent's. This holds wherever the program is,
  so also for `git lfs install --local`.
- **No submodules.** While the index holds a submodule entry, every command
  except unstaging is refused. A repository that uses submodules can't use
  git in the sandbox.
- **Nothing interactive**: no editor, no `add -p`, no `rebase -i`, no
  `rebase --exec`. No stdin. Merge, revert and rebase commits take git's
  own message unless `-m` gives one.
- **A workspace whose `.git` is a file** (a linked worktree) has no git in
  the sandbox: the shim has no endpoint, and the sandbox's own git finds no
  repository.
- **No formats that pad or truncate** (`%<`, `%>` in `--format`), and no
  revisions looked up by message text (`:/text`, `rev^{/text}`).
- **Every email in git's output is redacted**, authors' included.
- **None of the user's own git configuration applies**, only the
  repository's `.git/config`: the proxy's git runs with no global or system
  configuration. So:
  - **Git LFS repositories break.** The proxy has no git-lfs and no
    `filter.lfs` settings (set in `.git/config`, git is refused: see
    above), so every file git-lfs checked out on the host is
    modified for the proxy's git, and `add -A` or `commit -a` would commit
    the file itself in place of its pointer. A checkout writes the pointer
    where the host has the file.
  - **The global ignore file** (`core.excludesFile`, often
    `~/.config/git/ignore`) is not read: files only it ignores
    (`.DS_Store`, editor files) are untracked in the sandbox, and `add -A`
    adds them.
- **The proxy's git can be older than the host's** (alpine 3.22's in the
  proxy image): a repository that uses a newer format extension is refused.
- Output over 16 MiB and binary output are refused. A command has two
  minutes.

A refused command exits with 128 and says why; the proxy logs it as
`git refused` with the subcommand's name.
