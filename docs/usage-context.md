# Usage context

What an agent working in the sandbox should know. One short item per
topic; the details are in the linked docs.

## Git

- **Inside `/workspace`, `git` is a shim.** The command runs in the proxy
  on the user's real repository; you get its output redacted. There is no
  `/workspace/.git`, so tools that read `.git` themselves (libgit2, go-git,
  cargo git dependencies, `.git/HEAD` in build scripts) find no
  repository. Only the `git` command works.
- **Your commits are real.** They land in the user's repository, by the
  user's name and email, with real values where the files hold them.
- **Remotes are fixed at start.** Name them (`git push origin main`), never
  give a URL. `remote add` and `set-url` are refused. A push with a new
  secret in it waits for the user's approval in the console; run it again
  after that.
- **Some commands are refused** on purpose: `git grep`, `log -S`, `log -G`,
  `log --grep`, `-L`, `clean -x`, `stash -a`, `add -f` of an ignored secret
  file, `--git-dir`, `--work-tree`, `-c`, submodules. Don't work around
  them.
- **Outside `/workspace`, `git` is the image's own git.** A clone in
  `/tmp` works through the gateway (host must be in the policy's `allow`
  list). It has no access to the user's repository or credentials.

Details: [git.md](git.md).
