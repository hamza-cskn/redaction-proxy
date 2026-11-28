"""Git in the sandbox: the shim sends local commands to the proxy, which runs
git on the real repository. The sandbox sees markers in files and in git's
output; a commit made there holds the real values on the host."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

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

    t.build_proxy()
    t.build_sandbox(os.path.join(HERE, '..', 'misc'))  # any base with git
    t.up({'allow': []}, {'services': {}})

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

    code, out = t.sb('git push origin main')
    t.check('push is refused (no remotes yet)', code == 128 and 'not available in this sandbox' in out, out)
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
