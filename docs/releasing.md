# Making a release

A release is the program ready to run, so that nobody needs Go, make or this
repository to use it. It holds no images: `launch` builds those on the user's
machine. Nothing here publishes by itself. You push a tag, and later you press
"Publish".

## Once, before the first one

1. **This repository is public.** While it is private, the lines below answer
   "404", and the workflow stops where it signs the files: GitHub does that for
   private repositories only in its Enterprise plan.
2. **A tap for Homebrew:** a public repository `homebrew-tap` in your account,
   with an empty folder `Formula/`.
3. **Who may push a tag:** on GitHub, Settings > Rules > New tag ruleset, for
   `v*`, so that only you can start a release.

## Each time

1. `go generate ./internal/fsproj`: the list of Gradle's published jars.
2. `make test`, and CI is green.
3. Tag what is on `main` and push the tag. Versions are `v0.1.0`, `v0.1.1`, ...

   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

4. The workflow `release` tests, builds, installs the result on Linux and macOS
   on both architectures, and leaves a **draft** under Releases. Read it, then
   press "Publish release". Before that nobody can download anything.
5. Copy `redactproxy.rb` from the release into the tap as
   `Formula/redactproxy.rb`, and push that.

Then one of these is the whole installation:

```bash
curl -fsSL https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.sh | sh
brew install hamza-cskn/tap/redactproxy
```

```powershell
irm https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.ps1 | iex
```

A release is not taken back by deleting it: who has it keeps it. Put a fixed
one after it.

## What is in it

| File | |
|---|---|
| `redactproxy-<system>-<processor>.tar.gz` | the program, its licence and those of what it holds. The one for macOS carries the one for Linux, which the proxy's image is made from |
| `install.sh` | macOS, Linux and WSL. Installs into a folder of the user's, without root, offers the line for the PATH, and ends with `redactproxy doctor -computer`: what is missing is looked for in that one place |
| `install.ps1` | Windows. Without a Linux in WSL it says what Windows lacks, Docker Desktop too. With one it runs `install.sh` in there and shows what that says |
| `redactproxy.rb` | the Homebrew formula |
| `checksums.txt` | SHA-256 of all of these |

The version and the checksums stand in the installers and the formula
themselves. A script of one release installs that release and nothing else, and
the ones in `tools/release` install nothing: `curl | sh` from a branch does not
work, on purpose.

## What a user can check

```bash
gh attestation verify install.sh -R hamza-cskn/redaction-proxy
```

says that this file was built by this repository's workflow, from which commit.
And the same commit and the same Go make the same bytes: `make dist
VERSION=v0.1.0` in a clean checkout of the tag gives the same `checksums.txt`.

## Trying it without GitHub

```bash
make dist VERSION=v0.0.0 TRY=1
REDACTPROXY_FROM="$PWD/dist" sh dist/install.sh
```

`TRY=1` builds what is checked out, whatever it is. `go test ./tools/release`
runs the installers against invented releases: a wrong checksum, no network, no
permission to write, an unknown processor, a version that is there already. For
`install.ps1` it needs PowerShell (`pwsh`), and a stand-in answers for
`wsl.exe`.

## What it does not do

- **No signature from Apple.** macOS stops a program that a *browser* downloaded
  and Apple doesn't know. `curl` and Homebrew don't mark what they fetch, so
  both ways above work. A signature needs a paid Apple Developer account.
- **No images.** Publishing them is another decision
  ([open-decisions.md](open-decisions.md), 11).
