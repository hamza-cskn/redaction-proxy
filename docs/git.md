# Git in the sandbox

The sandbox's `.git` is a repository without a commit: the real one is never projected. `git`
there is a shim: what concerns the user's repository goes to the proxy, which
runs the real git on the real repository and returns the output redacted. For
all else the sandbox image's own git runs ([Two gits](#two-gits)).

The sandbox reads a projection of the working tree, so the proxy brings the
two in step before and after each command:

- **Before:** what the sandbox wrote goes to the real files, markers back
  to their values where the file holds them. Git then sees the real files:
  a commit holds real values, never a marker for a value the file held.
- **After:** what git wrote (another branch's files, a merge, a restored
  file) is projected again, redacted like any file, secrets that only the
  history held included. A value that was hidden in a line stays hidden
  wherever git puts the line, also where no rule would find it: a merge or a
  revert can bring it into a file of another name (see "A known value in
  clear" in [opencode.md](opencode.md)). While such a command runs, nothing
  else is projected. A `pull` fetches before that, and files flow until
  everything is there.

So `git log -p -- .env` shows markers, the same ones the file shows, and a
commit made in the sandbox is an ordinary commit on the host, by the host's
`user.name` and `user.email`.

The launcher turns this on when the workspace's `.git` is a directory. The
code is in `internal/gitexec`; the allowlist is `policy.go`.

## The `.git` without a commit

Many programs look whether there is a `.git` before they ask git anything, and stop
without one (husky, setuptools-scm), or want to put hooks there (yorkie, lefthook).
So `/workspace/.git` is there. It has a `HEAD` that names `main`, whatever your branch
is called, and the empty folders `objects` and `refs`: what makes a folder a repository
for programs that read it themselves (JGit, libgit2). Nothing of yours is in it: no
history, no setting, no name of a branch.

- **A command that points at it is about your repository**:
  `git --git-dir /workspace/.git describe --tags` gives your tag, and
  `git rev-parse --git-dir` answers `/workspace/.git`.
- **What the sandbox writes in it stays there.** Nothing of a `.git`, hooks and
  settings included, gets to your disk, by any name that a disk takes for it. The
  proxy never runs git on it. It is as new at the next start.
- **`git config core.hooksPath` is dropped with a warning.** Installers of hooks
  begin with it, and an error would stop an `npm install`. Your setting stays as it
  is: it would have your git run files that the sandbox writes.
- **Some projects have none**: a folder that is no repository, of course; one where
  git refuses `status` (a submodule, a filter or an include, below), since `go build`
  asks the repository that it finds and stops at the refusal; and one with
  a `pom.xml` that names `git-commit-id`, since that Maven plugin goes on without a
  `.git` but not with one that has no commit.

A program that reads the `.git` itself can stop because it has no commit, where it
would go on without a repository. `rm -r /workspace/.git` in the sandbox helps, and the
git command goes on as before.

## Two gits

- **The proxy's git** has the user's repository: every command given in
  `/workspace`, or for it from elsewhere (`git -C /workspace log`), and a clone
  that you are to have (below).
- **The image's own git** has what isn't about that repository. Package managers
  need it: Bundler, pip, Composer and npm clone a package into a cache from the
  project's folder, and go on in there. It is taken for
  - a command whose repository is another one: by the current folder, `-C`,
    `--git-dir` or `GIT_DIR`, or since the sandbox's git made it in `/workspace`;
  - `git clone` to a place outside `/workspace`, or of a repository that only the
    sandbox has; `git ls-remote <url>`, or of such a repository;
  - `git init` everywhere but where you have a repository;
  - `git http-backend` and `git daemon`, which serve the sandbox's repositories;
  - `git config --global` and `--system`, which are the sandbox's own settings;
  - `git help`, `git --help` and `git <command> --help`.

  It has no key of the user's, and the network through the gateway only, like every
  program there. An image without git says so where one is needed (add it with
  `launch -sandbox-dockerfile`). What it commits stays in the sandbox, also in a
  clone that was moved into `/workspace`: you get the files, not its `.git`. A
  clone made there (`git clone <url> libs/x`) is yours with its history.

Build tools and tests make repositories below `/workspace` too: Mix in `deps/`,
CMake in `build/`, Composer in `vendor/`, crates.io's local index in `tmp/`. The
shim asks the proxy, which knows what git ignores and what the policy names:

- **A folder that git ignores** is the sandbox's alone, and so is a repository in it.
  You get nothing from there, and the sandbox doesn't see what you have in it.
- **A clone into any other folder** is made by the proxy, and you have it with its
  history, if its host is in `allow` and the proxy takes the options (Remotes,
  below). If not, the sandbox's git makes it, through the gateway: what GitHub gives
  to everybody, for one ([opencode.md](opencode.md)).
- **`git init` in any other folder** makes a repository of the sandbox's, too.

Of the last two you get the files, like all that the sandbox writes, but not the
`.git`, and nothing that its settings name runs on your computer. git says so on
stderr, and also that a clone is made without your keys. Where you have a repository
already, `git init` leaves it as it is, as git does.

What can't be told goes to the proxy, and is refused there if it isn't on the list.
The shim makes the choice (`internal/gitexec/route.go`). It runs in the sandbox,
where the image's git can be called without it: no rule rests on the choice, and the
proxy asks the same of what it gets. A repository of the user's with the files of
another folder (`GIT_WORK_TREE=/srv/release git checkout -f`) is refused: the proxy
would write the user's own.

## What works

- Reading: `status`, `diff`, `log`, `show`, `blame`, `ls-files`,
  `merge-base`, `rev-parse`, `remote -v`, `remote get-url`, `config --get`,
  `config --list`.
- Writing `.git`: `add`, `commit`, `branch`, `tag`, `reset`,
  `restore --staged`.
- Remotes: `fetch`, `pull`, `push`, `ls-remote`, and `clone` into a
  directory of the workspace (see below).
- Writing the working tree: `checkout` and `switch` to any revision,
  `checkout -- file`, `restore`, `reset --hard`, `stash` (push, pop, apply,
  list, show, drop, clear), `merge`, `rebase`, `cherry-pick`, `revert`
  (each with `--continue`, `--abort`), `rm`, `mv`, `clean -fd`, and `clean -x`, `-X` for the sandbox's own files.

A conflict is resolved as on the host: git writes its conflict markers into
the real file, the sandbox sees them (redacted), edits, and runs `git add`
and `--continue`. They are always in git's plain style, without the common
version between the two sides, whatever `merge.conflictStyle` says, and a
rebase is always done by merges (`rebase.backend`).

The number of a commit is shown wherever git prints it, and so is that of a tag, a
folder or a file: build tools make a version of it. One of your values that only looks
like such a number stays hidden: the proxy asks the repository whether it has something
by that number.

## What git prints of a file

`log -p`, `show HEAD~1:mail.ts` and `blame` print files as they once were, and
the commonest accident of all is in there: a password stood in the code
(`setPassword("…")`) until a commit moved it to `.env`. So the proxy reads every
version of a file that git prints lines of as it reads the file on your disk:
with its name, its language and its encoding, without the signs of a patch, and
the old version and the new one each as a text of its own. That finds a value
whose name stands above the hunk, and the lines of a private key whose `BEGIN`
does. What is found is a known value from then on, and hidden in your files too
if it still stands somewhere.

- **A text that is not in UTF-8** (Windows-1254, UTF-16, UTF-32) is shown in
  UTF-8, and a line on stderr says which files that are. Of a file that mixes
  encodings so that a value in it can't be hidden, and of one whose lines are no
  text, the lines are left out, and one in their place says why. The rest of the
  output comes. If there is nothing else in it (`show HEAD:setup.ps1`), the
  command is refused.
- **A value of several lines** has a marker in each of them if its name says what it
  is. One that is known by its form (a private key, a block of base64) has its marker
  in the first line that is shown.
  Where two versions have the same line in two values (the last line of a key
  that was replaced), it is shown as one that changed.
- **It takes time**, by the size of the files and not of the patch: for the last
  50 commits one or two seconds of a processor more than without (3.3 instead of
  2.2, and 2.9 instead of 1.0 where large files changed in a line or two). A long
  output takes less than it did, 1,000 commits 41 seconds instead of 146, for it
  is no longer read in one piece.
- **What can't be read like this isn't shown.** The sandbox chooses what else a
  command prints, so nothing may be read with less care because there is much of
  it. Git and the reading have a minute and a half together. Files are read in
  the order in which git prints them, and those that come later than that are
  left out. A line in their place says so, and to ask for fewer files or
  commits. It takes megabytes of patches: `log -p` over all of a long history. A
  version over 16 MiB is left out too, and one that git doesn't have (a file on
  your disk that changed just then).

## Remotes

`fetch`, `pull` and `push` run in the proxy too. Git itself never connects
to a remote: for the one command each remote's URL leads to the proxy, which
makes the connection.

- **The remotes are the ones `.git/config` had when the sandbox started.**
  They are named (`git push origin main`), never given as a URL.
  `remote add` and `set-url` are refused: add the remote on the host and
  start again. When the configuration's remotes changed on the host since
  the start, no command reaches a remote until the next start.
- **The remote's host must be in the policy's `allow` list** (with `:22`
  for an SSH remote). The connection is the gateway's: its resolver, and
  never a local or link-local address.
- **HTTPS:** the proxy sends the token that a credential file given at
  launch binds to the host (`~/.git-credentials`, `~/.netrc`), and only
  after the host asked for one. The user name is the one in the remote's
  URL, or `git`. Git holds no credential, and no credential helper, askpass
  or proxy program of the configuration runs.
- **SSH:** the proxy opens the session with the keys of `-ssh-key` and
  checks the host's key against the `-ssh-known-hosts` file. Without both,
  an SSH remote is refused. Git runs no `ssh`.
- **Before a push, the proxy scans the lines it adds**: the commits the
  remote does not have (by the remote-tracking branches, as last fetched).
  A password, key or token in them that the remote's tree does not hold yet
  stops the push; it waits for approval in the console (field `push`), and
  the push goes when it is run again after that. Approval is for the value
  and the host. Values the remote holds already, and everything else, go
  without a question. A commit that holds a marker in place of its value, or
  an e-mail address's stand-in, is never pushed.
  The same holds for the stand-in of an IP address, a host name or a JWT.
  A file that git takes for a binary one is read as well, whether by its bytes
  or because a `.gitattributes` calls it so, and so is a text in UTF-16 or
  UTF-32. The lines are read by the language of their file, and with the lines
  around them that the remote has long since: the name of a value can stand on one
  of these. A tag on a file or a directory instead of a commit is refused, since no
  commit shows what it adds.
- **A pull** writes the working tree on the real side; what it brought
  reaches the sandbox redacted. A merge names the remote in its message as
  your own git does (`Merge branch 'main' of github.com:you/app`), without
  a user or a password that stands in its URL.
- **`git clone <url> [dir]`** inside the workspace runs in the proxy with
  the same checks (https or ssh, host in `allow`, the bound token or the
  proxy's key). The files arrive redacted; the clone's `.git` stays on the
  real side. All other clones are the image's own git's ("Two gits").
- **Git inside a repository of the workspace** (such a clone, or one the
  user keeps there: a directory with its own `.git` directory) runs on that
  repository, under the same rules as the workspace's own. Its remotes are
  the ones its configuration has at its first command after the proxy
  started; for a clone, the URL it was cloned from. A commit there is by
  the `user.name` and `user.email` its own `.git/config` sets, and by the
  host's where it sets none. `git add` of such a directory in the
  workspace's repository would add it as a submodule (see below).

Not there: `--mirror`, `--recurse-submodules`, options that name the program
on the other side (`--upload-pack`, `--receive-pack`), `git://` and local
path remotes, redirects to another URL, a repository whose `.git/config`
rewrites URLs (`url.*.insteadOf`). A remote command has ten minutes.

## Known limits

- **Tools that read `.git` themselves see no history.** Anything built on libgit2,
  JGit, go-git or an implementation of its own finds a repository without a commit,
  and stops if it needs one (git-cliff, Grgit's `head()`). Only programs that call the
  `git` command get answers about yours.
- **Your ignored files are out of git's reach.** `clean -x` and `clean -X` delete
  the ignored files that the sandbox made (`dist/`, `node_modules/`), in the sandbox,
  and none of yours, also not one that the sandbox sees (`.env`): git keeps no copy
  of what it deletes, and most of yours the sandbox never saw. Patterns and `-e` are
  refused with them, as is `stash -a`. `add -f` of an ignored
  secret file (`.env`, a key) is refused: its values would be in the
  history.
- **What git deletes is gone**, as on the host: `clean`, `reset --hard`,
  `checkout -- file` don't go through the proxy's trash.
- **A file or directory whose name is redacted** can't be named to git: the
  sandbox knows it by its marker, git by its real name. `add -A` and
  `commit -a` take it along, and so does a pattern (`add 'certs/*'`).
- **A pattern is matched with the names that the sandbox sees**
  (`ls-files 'certs/8*'`, `log -- ':!certs/8*'`, `tag -l`, `branch --list`,
  `describe --match`, `ls-remote origin 'v*'`). With the real ones, git's answer
  would tell a hidden name a character at a time. A name with nothing hidden in it
  is matched as ever. Where git can't be told so, the command is refused: `clean`
  with a pattern that takes a redacted name, `log --follow` with one that could, a
  star for a part of a name in a refspec (`refs/heads/deploy-8*`; `refs/heads/*`
  is taken), and a pattern that could match more than about 5,000 redacted names.
  The first pattern given to `log`, `show` or `rev-list` has the names of all files
  in the history read, once: about a second for 12,000 of them. If that takes a
  minute, it is refused. What stays open: the patterns in a `.gitignore` or
  `.gitattributes` are matched with the real names, and git sorts its lists by them.
- **A directory with no file in it** is not in the real workspace: run git
  one level up.
- **Both sides changed a file** between two commands (you on the host, the
  agent in the sandbox): the real one is kept, as without git; the
  sandbox's is in the state directory.
- **A cut is never pushed.** `__redacted_cut__<id>__` stands for text too
  large for the store ([opencode.md](opencode.md), The faces), and a file
  copied or renamed in the sandbox has the cut only. A push that adds one is
  refused. Rename such a file with `git mv`, not with `mv`.
- **A large value shows in small parts.** One over 8 KiB isn't in the store,
  sums of its pieces are ([opencode.md](opencode.md), A known value in clear):
  `log -p`, `show`, `diff` and `blame` have a cut in its place, each line of a
  wrapped one its own, and so has the file after `git mv .env.prod notes.txt`.
  Less than 32 characters of it stay in clear where they stand alone: the
  short last line of a wrapped value in a diff without the line above it.
- **A file that can't be searched for secrets isn't shown**, and the others
  are. `log -p`, `diff` and `show` have its first line (`diff --git a/x b/x`) and
  the reason in its place; the same for a commit whose message can't be searched.
  Where nothing says what belongs to which file (`show REV:file`,
  `log --format=%s`), the output is refused as a whole; the command has run all
  the same. A push that adds such a file is refused and names it.
- **No content search by pattern.** `git grep`, `log -S`, `log -G`,
  `log --grep` and `-L` are refused: a search tells what a hidden value is.
  Whether a commit comes or none is the answer already, whatever is hidden in
  it. `grep` in the sandbox searches the files, with their markers.
- **No repository or configuration overrides** for the user's repository.
  `--git-dir` and `--work-tree` may name `/workspace` and its `.git`; every other
  option that names a file or a program is refused. So is `-c`,
  except for the hardening settings Claude Code puts before each call
  (`hook.*`, `core.hooksPath`, `core.fsmonitor` and a few more): those are
  accepted and dropped, because the proxy sets its own. No setting of the
  agent's reaches git.
- **Hooks don't run**, commits are not signed and signatures are not
  checked. The file system monitor, pager and editor of the repository's
  configuration are not used.
- **An encoding that an attributes file gives a file doesn't hold** for the
  proxy's git (`working-tree-encoding`), and neither does `ident`, which writes
  a hash into the file. The sandbox writes `.gitattributes`, and in a file in
  UTF-7 or EBCDIC no rule finds the password. Nothing in your `.git` is changed for it:
  your own git goes by your attributes as ever, also at the same moment. A file
  that stands on your disk in such an encoding stays as it is: a command that
  would take it into a commit, or write such files (`add -A`, `commit -a`,
  `switch`, `merge`), is refused and names it, and you run it on the host. One
  that a branch brings is written in UTF-8, and git says so.
- **A `gradle-wrapper.jar` that git writes stays if Gradle published it**, or
  if the same one was on your disk before. Your own `./gradlew` runs it, and no
  diff shows what it does. Any other (`git mv` to that name, a branch, a clone)
  is taken back, what was in its place is there again, and git says so. Check it
  out on the host if you want it. What is committed isn't looked at: after such a
  `git mv` a commit has the jar, and a checkout on the host brings it. The patch
  names it as a binary file that is new.
- **A folder that git takes for a repository doesn't get to your disk**,
  whatever its name: `HEAD`, `objects` and `refs` are enough, or `HEAD` and
  `commondir`. Your own `git status` in there runs what its `config` names, and
  a shell's prompt or an editor does that by itself. The piece that would make
  it one stays in the sandbox, and you are told once. If git writes one
  (`git mv`, a branch, a clone), its `HEAD` is taken away again, and git says
  so. One that you have among your files, test data of a git tool, is there for
  the sandbox and stays: what is changed in its `config`, `config.worktree`,
  `commondir` or `hooks/` doesn't get to your disk. What is committed isn't
  looked at, as with the jar. `git config --global safe.bareRepository explicit`
  keeps your git out of all such folders.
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
- **No submodules.** While the index holds a submodule entry, every command that
  looks at the index or at the workspace's files is refused (`status`, `diff`,
  `add`, `commit`, `switch`, `pull` ...), except unstaging: git would go into the
  submodule's folder and run the configuration that lies there. What asks the
  repository alone answers: `log`, `show`, `remote -v`, `config --get`,
  `rev-parse`, `branch`, `tag`, `describe` without `--dirty`. A patch in the
  history names the submodule's commit, and nothing of what changed in it.
- **Nothing interactive**: no editor, no `add -p`, no `rebase -i`, no
  `rebase --exec`. No stdin. Merge, revert and rebase commits take git's
  own message unless `-m` gives one.
- **A workspace whose `.git` is a file** (a linked worktree) has no git in
  the sandbox: the shim has no endpoint, and the sandbox's own git finds no
  repository.
- **No formats that pad or truncate** (`%<`, `%>` in `--format`), wrap lines
  (`%w(…)`), make a file's name of a subject (`%f`, `:sanitize`) or print the
  value of a trailer without its key (`valueonly`, or a `key_value_separator`
  other than `:` and `=`; keys like `Reviewed-by` can go without): a value is
  not recognized in what is left of it. And no revisions looked up by message
  text (`:/text`, `rev^{/text}`).
- **What stands around a text says nothing about it**, since the sandbox
  chooses the format: `--format='version: %s'` makes no version of an address.
  What git fills into a format is read alone, then all of it together (see "A
  known value in clear" in [opencode.md](opencode.md)). The lines of a secret
  file (`.env`) are read by the stricter rules in `diff`, `show`, `log -p` and
  `blame` too, and what `config --get NAME` prints as `NAME=value`.
- **A file by its hash has no name.** `git show 1a2b3c4` reads it as one full of
  secrets, in each language that it can be in. One that only its name makes a
  secret, a lone password in `secrets/db_password.txt`, is in clear there.
  `git show HEAD~1:secrets/db_password.txt` hides it. A plain word under a
  password's name there is hidden everywhere from then on, like one in a secret file.
- **What git calls a file isn't always its path.** `git diff HEAD~1:conf HEAD:conf`
  says `compose.yml` of `conf/compose.yml`, and the proxy reads it as what it is.
  If nothing says the directory (a tree by its hash or its tag: `git diff 1a2b3c4
  5d6e7f8`), more is hidden than in the file: `config` can be `.kube/config`, and a
  plain word that is hidden somewhere is hidden in all of them. A file of the
  sandbox's by the name that git prints takes nothing away from that.
- **By an ordinary name an old version of a secret file is an ordinary file.** You
  can have renamed it before a merge, whose diff says the new name of both
  versions. The sandbox can give it one itself (`git checkout OLD:.kube -- config`;
  `git reset OLD -- .env`, then `git mv .env plain.txt`). What only the rules for a
  secret file find there is in clear, unless the sandbox had that version as a file:
  a value under a name that says nothing (`MY_THING=...`), also a random one.
  `git show OLD:.env` hides it.
- **Some output differs from git's own.** `--stat=WIDTH` is `--stat`, `--graph`
  is left out beside a patch, and so is the line that git puts behind a hunk's
  place (`@@ -1,7 +1,7 @@ func main() {`) where git cuts it off: from 77
  bytes on, and always in a merge's.
- **The hash of a file can tell a short value in it.** `git rev-parse
  HEAD:config.yml` and the `index 1a2b..3c4d` line of a diff show the hash of
  the file as it is. The sandbox knows the rest of the file. So it can try every
  PIN, or every word of a list, until the hash is the same, and asks nobody for
  it. A value that can't be guessed is safe (`hash` in
  [open-decisions.md](open-decisions.md)).
- **A version that the sandbox doesn't have** (an old commit's, a file that is
  gone) can have a line that is the same as one that the sandbox put a plain word
  into (see "A known value in clear" in [opencode.md](opencode.md)). The word is
  hidden there too: only you could have copied it. It makes no difference if the
  sandbox has made a file of that name since. But a line that it reads in clear in
  the file as it is now stays so in the old versions.
- **Every email in git's output is redacted**, authors' included. What the
  sandbox shows in its place is not put back in git's arguments: in a commit
  message (`Co-authored-by:`) it stays, after `--author` it finds nothing.
- **None of the user's own git configuration applies**, only the
  repository's `.git/config`: the proxy's git runs with no global or system
  configuration. So:
  - **A repository of another user** (a colleague's, or one on a disk or a share
    that is mounted for somebody else) opens only if your own git does. It is
    asked at the start, and if it refuses, the launcher says what to type to
    trust the folder (`safe.directory`). The proxy's git goes by its answer, for
    this folder and the repositories in it.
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
- Output over 16 MiB and binary output are refused. A command has two minutes.
  Git is stopped then, and what it has printed until then isn't shown.

A refused command exits with 128 and says why; the proxy logs it as
`git refused` with the subcommand's name.
