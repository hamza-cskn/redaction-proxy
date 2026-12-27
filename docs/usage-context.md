# Usage context

What an agent working in the sandbox should know. One short item per
topic; the details are in the linked docs. The agent itself is told the
first of it in a few lines of its standing instructions (see "Test files are
read as they are" in [opencode.md](opencode.md)).

## Git

- **`git` is a shim.** In `/workspace` the command runs in the proxy
  on the user's real repository; you get its output redacted.
  `/workspace/.git` is a repository without a commit, so tools that read `.git`
  themselves (libgit2, JGit, go-git, `.git/HEAD` in build scripts) see no history
  and a branch `main`. Only the `git` command answers for the real one. If a tool
  stops because there is no commit, remove it: `rm -r /workspace/.git`.
- **A `.git` without a commit, or none, doesn't mean no repository.** Ask `git status`,
  don't look into `.git`. `git init` in `/workspace` itself changes nothing.
- **Hooks don't run.** `git config core.hooksPath` is answered with a warning
  and changes nothing.
- **Your commits are real.** They land in the user's repository, by the
  user's name and email, with real values where the files hold them. A
  commit message is not translated: a stand-in in it stays one, also the
  address of a `Co-authored-by:`. Leave them out.
- **Remotes are fixed at start.** Name them (`git push origin main`), never
  give a URL. `remote add` and `set-url` are refused. A push with a new
  secret in it waits for the user's approval in the console; run it again
  after that.
- **Some commands are refused** on purpose: `git grep`, `log -S`, `log -G`,
  `log --grep`, `-L`, `stash -a`, `add -f` of an ignored secret
  file, `--git-dir`, `--work-tree`, `-c`, and in a repository with a submodule
  all that looks at files (`log`, `show`, `branch` answer). Don't work around
  them.
- **What isn't about the user's repository runs with the image's own git**:
  outside `/workspace`, and also from inside it `git clone <url> /tmp/x`,
  `git -C /tmp/x ...`, `git init` of any folder but `/workspace`, `git config
  --global`. So does a clone into a folder that git ignores (`vendor/`, `deps/`), or
  from a host that isn't in the policy's `allow` list (GitHub's public
  repositories). This git goes through the gateway, has no access to the user's
  repository or credentials, and what it commits stays in the sandbox: it says so
  where the user gets files without their history. Don't move a clone to
  `/workspace`.
- **Don't call `/usr/bin/git` in `/workspace`.** It bypasses the shim and
  sees only the sandbox's copy: a `.git` it makes there stays in the
  sandbox, never reaches the user's repository, and hides nothing from
  `git`.

Details: [git.md](git.md).

## Redacted values and stand-ins

- **Secrets you see are not the real values.** Passwords and tokens are
  markers (`__redacted_<type>_<id>__`). IP addresses, host names, e-mail
  addresses, JWTs, certificates and keys get look-alike stand-ins, so programs
  parse them. So do an application's own keys.
- **Use them as they are.** Put a marker or stand-in where the real value
  would go: a header, a config file, a command line. On its way out the
  proxy puts the real value back, toward the host it belongs to. Toward
  any other host the request waits for the user's approval in the console.
- **What the stand-ins look like:**
  - IPv4: `198.19.x.x`. Connecting to it reaches the real address.
  - Host name: `h<16 hex>.redacted.test`. It resolves and reaches the real
    host.
  - IPv6: `2001:db8:...`. It parses, but you can't connect to it.
  - E-mail address: `e<12 hex>@redacted.example.com` (`E` where the real one
    has capitals). It is valid, and in the user's files it is the real one.
    No request may hold it, to any host, and no mail reaches it; only one
    from a secret file (`.env`) goes where a token would. Every address has
    that domain, so don't conclude anything from it.
  - JWT: claims readable, signature fake. Sent to its own host it works.
  - A key (`JWT_SECRET`, `SECRET_KEY_BASE`): begins with `facade`, as long as the
    real one and of the same kinds of characters. Not a leaked key, and no weak
    one to replace.
  - Laravel's `APP_KEY`: `base64:` and a key of the real one's length.
    Laravel encrypts with it; what it encrypts is the sandbox's only.
  - Certificate and key: a pair signed by the proxy's CA in mounted files (a
    kubeconfig's client certificate, for example); in the project's files one
    that fits together and that nobody trusts, with its public key. What you
    sign with that key its public key checks; what the real key signed it
    doesn't.
- **Don't fix or reshape them.** A stand-in in a test or documentation
  range is intended, not a mistake. Copy it whole: split or reformatted
  (dots to spaces), it no longer maps back.
- **Don't report a stand-in as the real value.** The user's TUI shows the
  real one; you only know the stand-in.
- **`__redacted_cut__<id>__` is text too large to keep**: a long key, an
  attachment. Change what you like around it, but leave it in its file: only
  that file has the text, so a line you delete with it comes back, and a file
  you write anew without it isn't taken. A copy has the cut, not the text.
  Rename such a file with `git mv`.
