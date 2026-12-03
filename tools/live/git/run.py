"""Git in the sandbox: the shim sends its commands to the proxy, which runs
git on the real repository. The sandbox sees markers in files and in git's
output; a commit made there holds the real values on the host. Fetch, pull,
push and clone go to a git host (HTTPS behind a token, SSH with a key)
through the proxy, which holds the token and the key."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import ROOT, Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))

t = Live('git', 7381)
try:
    main, other = 'ghp_' + rnd(36), 'ghp_' + rnd(36)
    host = lambda *a: run('git', '-C', t.ws, *a).stdout
    env = lambda token: 'MODE=a\nGITHUB_TOKEN=%s\n' % token
    host('init', '-q', '-b', 'main')
    host('config', 'user.name', 'Live Tester')
    host('config', 'user.email', 'live@rplive.test')
    write(t.ws + '/deploy/app.env', env(main))
    write(t.ws + '/README.md', 'main\n')
    host('add', '-A')
    host('commit', '-q', '-m', 'init')
    host('checkout', '-q', '-b', 'other')
    write(t.ws + '/deploy/app.env', env(other))
    host('commit', '-q', '-am', 'another token')
    host('checkout', '-q', 'main')

    # The git host: two bare repositories, one behind HTTPS and a token, one
    # behind SSH. The workspace's remotes are there before the launch.
    GIT, token = 'git.corp.test', 'ghp_' + rnd(36)
    srv = t.path('srv')
    for repo in ('org/app.git', 'org/mirror.git'):
        run('git', 'clone', '-q', '--bare', t.ws, srv + '/' + repo)
        run('git', '-C', srv + '/' + repo, 'config', 'http.receivepack', 'true')
    bare = lambda *a: run('git', '-C', srv + '/org/app.git', *a).stdout
    host('remote', 'add', 'origin', 'https://%s/org/app.git' % GIT)
    host('remote', 'add', 'mirror', 'git@%s:org/mirror.git' % GIT)
    host('update-ref', 'refs/remotes/origin/main', 'main')
    host('update-ref', 'refs/remotes/mirror/main', 'main')
    certs = t.certs([GIT])
    arch = run('docker', 'version', '-f', '{{.Server.Arch}}').stdout.strip()
    run('go', 'build', '-o', t.path('bin/gitsrv'), './tools/live/git/server', cwd=ROOT, env=dict(os.environ, GOOS='linux', GOARCH=arch, CGO_ENABLED='0'))
    os.makedirs(t.path('ssh'))
    for n in ('hostkey', 'client'):
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'rplive-' + n, '-f', t.path('ssh', n))
    os.chmod(t.path('ssh/hostkey'), 0o644)  # the server's container user must read it
    write(t.path('known_hosts'), '%s %s\n' % (GIT, ' '.join(open(t.path('ssh/hostkey.pub')).read().split()[:2])))
    write(t.path('git-credentials'), 'https://ci:%s@%s\n' % (token, GIT), 0o600)

    t.build_proxy()
    t.build_sandbox(os.path.join(HERE, '..', 'misc'))  # any base with git
    extra = {'services': {'githost': {
        'image': 'buildpack-deps:bookworm-scm', 'user': '%d:%d' % (os.getuid(), os.getgid()),
        'command': ['/usr/local/bin/gitsrv', '-root', '/srv', '-token', token, '-cert', '/c/leaf.pem', '-key', '/c/leaf.key',
                    '-host-key', '/ssh/hostkey', '-authorized-key', '/ssh/client.pub'],
        'volumes': [t.path('bin/gitsrv') + ':/usr/local/bin/gitsrv:ro', srv + ':/srv', certs + ':/c:ro', t.path('ssh') + ':/ssh:ro'],
        'networks': {'default': {'aliases': [GIT]}}}}}
    t.up({'allow': [GIT, GIT + ':22']}, extra, upstream_ca=certs + '/ca.pem', ssh_keys=[t.path('ssh/client')],
         ssh_known_hosts=t.path('known_hosts'), mounts=[(t.path('git-credentials'), '/home/sandbox/.git-credentials')])

    code, out = t.sb('git status --short && git rev-parse --show-toplevel --abbrev-ref HEAD')
    t.check('status in the sandbox: a clean tree on main, at /workspace', code == 0 and out == '/workspace\nmain\n', out)
    code, out = t.sb('git log -p --all -- deploy/app.env')
    t.check('log -p of the secret file shows markers, no token',
            code == 0 and out.count('GITHUB_TOKEN=__redacted_') == 3 and main not in out and other not in out, out)

    code, out = t.sb('sed -i s/MODE=a/MODE=b/ deploy/app.env && git commit -am "mode b" && git log -1 --format="%an %s"')
    t.check('commit in the sandbox, as the host\'s committer', code == 0 and out.endswith('Live Tester mode b\n'), out)
    t.check('the host sees the commit with the real value', host('show', 'HEAD:deploy/app.env') == env(main).replace('MODE=a', 'MODE=b'))
    t.check('the host\'s tree is clean after it', host('status', '--porcelain') == '', host('status', '--porcelain'))

    code, out = t.sb('git checkout other && cat deploy/app.env')
    t.check('checkout of another branch: its file reaches the sandbox redacted',
            code == 0 and 'MODE=a\nGITHUB_TOKEN=__redacted_' in out and other not in out and main not in out, out)
    t.check('the real file is the other branch\'s', open(t.ws + '/deploy/app.env').read() == env(other))
    code, out = t.sb('echo note > NOTES.md && git stash -u && git switch main && git stash pop && git status --short')
    t.check('stash, switch back and pop', code == 0 and '\n?? NOTES.md\n' in out and open(t.ws + '/NOTES.md').read() == 'note\n', out)

    # Remotes: the ones the repository had at the launch, through the proxy.
    code, out = t.sb('git fetch origin && git push origin main')
    t.check('fetch and push over HTTPS: the proxy sends the token', code == 0 and bare('rev-parse', 'main') == host('rev-parse', 'main')
            and token not in out and 'HTTP OK POST /org/app.git/git-receive-pack' in t.logs('githost'), out + t.logs('githost')[-1500:])
    code, out = t.sb('git push mirror main && git fetch mirror && git ls-remote --heads mirror')
    t.check('push and fetch over SSH: the proxy\'s key, the known host key', code == 0 and 'SSH EXEC user=git git-receive-pack' in t.logs('githost')
            and run('git', '-C', srv + '/org/mirror.git', 'rev-parse', 'main').stdout == host('rev-parse', 'main'), out + t.logs('githost')[-1500:])
    theirs = 'ghp_' + rnd(36)
    run('git', 'clone', '-q', srv + '/org/app.git', t.path('other'))
    write(t.path('other/deploy/prod.env'), 'GITHUB_TOKEN=%s\n' % theirs)
    for a in (['add', '-A'], ['-c', 'user.name=Other', '-c', 'user.email=other@rplive.test', 'commit', '-q', '-m', 'prod'], ['push', '-q', 'origin', 'main']):
        run('git', '-C', t.path('other'), *a)
    code, out = t.sb('git pull origin main && cat deploy/prod.env')
    t.check('pull: the remote\'s change reaches the sandbox redacted', code == 0 and 'GITHUB_TOKEN=__redacted_' in out and theirs not in out
            and open(t.ws + '/deploy/prod.env').read() == 'GITHUB_TOKEN=%s\n' % theirs, out)
    fresh = 'ghp_' + rnd(36)
    code, out = t.sb('echo API_TOKEN=%s > .env && git add .env && git commit -q -m settings && git push origin main' % fresh)
    t.check('a push that adds a secret the remote does not hold is held', code == 128 and 'approval' in out and fresh not in out
            and bare('rev-parse', 'main') != host('rev-parse', 'main'), out)
    t.check('it waits in the console', t.approve(GIT, 'token') == 1)
    code, out = t.sb('git push origin main')
    t.check('approved, the push goes', code == 0 and bare('rev-parse', 'main') == host('rev-parse', 'main'), out)
    code, out = t.sb('git clone -q https://%s/org/app.git libs/app && cat libs/app/deploy/app.env && ls -a libs/app' % GIT)
    t.check('clone into the workspace: files redacted, no .git in the sandbox', code == 0 and 'GITHUB_TOKEN=__redacted_' in out and main not in out
            and '.git\n' not in out and os.path.isdir(t.ws + '/libs/app/.git'), out)
    # Git inside the clone is the clone's: its tree, its one remote, a commit of its own.
    clone = lambda *a: run('git', '-C', t.ws + '/libs/app', *a).stdout
    code, out = t.sb('cd libs/app && git rev-parse --show-toplevel && git status --short && git remote && echo cloned >> README.md && git status --short')
    t.check('git inside the clone runs on the clone', code == 0 and out == '/workspace/libs/app\norigin\n M README.md\n', out)
    code, out = t.sb('cd libs/app && git commit -q -am "in the clone" && git log -1 --format="%an %s" && git fetch origin && cd /workspace && git log -1 --format=%s && git status --short')
    t.check('a commit inside the clone lands in the clone, not in the workspace\'s repository',
            code == 0 and out == 'Live Tester in the clone\nsettings\n?? NOTES.md\n?? libs/\n' and clone('log', '-1', '--format=%s') == 'in the clone\n' and host('log', '-1', '--format=%s') == 'settings\n', out)
    code, out = t.sb('git remote add evil https://%s/org/app.git; git fetch https://%s/org/app.git; git push evil main; echo done' % (GIT, GIT))
    t.check('no remote is added, and a URL is no remote', out.count('fatal:') == 3 and 'evil' not in host('remote'), out)
    code, out = t.sb('cd /tmp && git -c credential.helper=store ls-remote --heads https://%s/org/app.git' % GIT)
    t.known('outside the workspace, the image\'s git reaches a private repository through the gateway (binary responses are refused)', code == 0 and 'refs/heads/main' in out)
    code, out = t.sb('git grep ghp_')
    t.check('a content search is refused', code == 128, out)
    code, out = t.sb('cd /tmp && git init -q scratch && cd scratch && git status --short && echo own-git')
    t.check('outside the workspace the image\'s own git runs', code == 0 and 'own-git' in out, out)

    # Last: from here on git is refused in the workspace.
    host('config', 'include.path', '../.gitconfig')
    code, out = t.sb('printf "[diff]\\n\\texternal = touch ran;\\n" > .gitconfig && echo more >> README.md && git diff; echo code=$?')
    t.check('a configuration that includes a workspace file: git is refused, nothing of the agent\'s runs',
            'includes .gitconfig' in out and 'code=128' in out and not os.path.exists(t.ws + '/ran'), out)
    sys.exit(t.finish())
finally:
    t.down()
