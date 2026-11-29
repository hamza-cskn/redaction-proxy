"""Package managers behind the proxy: npm publish, pip, Gradle and Maven
against one fake registry (npm.test, pypi.test, maven.test, gradle.test)."""
import os, shutil, sys, base64
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from live import Live, rnd, run, write

HERE = os.path.dirname(os.path.abspath(__file__))
HOSTS = ['npm.test', 'pypi.test', 'maven.test', 'gradle.test']

t = Live('pkg', 7371)
try:
    S = {'NPM_TOKEN': 'npm_' + rnd(36), 'PIP_PASS': rnd(28), 'MVN_PASS': rnd(28), 'GRADLE_PASS': rnd(28)}
    t.build_proxy()
    t.build_sandbox(HERE)
    certs = t.certs(HOSTS)
    shutil.copytree(HERE + '/ws', t.ws, dirs_exist_ok=True)
    write(t.ws + '/npm/.npmrc', 'registry=https://npm.test/\n//npm.test/:_authToken=%s\n' % S['NPM_TOKEN'])
    write(t.ws + '/gradle/gradle.properties', 'repoUser=gradleuser\nrepoPassword=%s\n' % S['GRADLE_PASS'])
    write(t.path('creds/pip.conf'), '[global]\nindex-url = https://deploy:%s@pypi.test/simple/\n' % S['PIP_PASS'])
    write(t.path('creds/settings.xml'), '<settings>\n  <servers>\n    <server>\n      <id>corp</id>\n      <username>mvnuser</username>\n'
          '      <password>%s</password>\n    </server>\n  </servers>\n</settings>\n' % S['MVN_PASS'])
    write(t.path('creds/declared.json'), '["%s"]' % S['MVN_PASS'])  # an XML password is not detected on its own
    extra = {'services': {'upstream': {
        'image': 'python:3.13-slim', 'command': ['python3', '-u', '/server.py'], 'environment': S,
        'volumes': [certs + ':/certs:ro', HERE + '/server.py:/server.py:ro'],
        'networks': {'default': {'aliases': HOSTS}}}}}
    t.up({'allow': HOSTS, 'registries': HOSTS}, extra, upstream_ca=certs + '/ca.pem', declared=t.path('creds/declared.json'),
         mounts=[(t.path('creds/settings.xml'), '/home/sandbox/.m2/settings.xml'), (t.path('creds/pip.conf'), '/etc/pip.conf')])

    def reqs(host=None):
        return [l for l in t.logs('upstream').splitlines() if l.startswith('REQ') and (host is None or 'host=%s ' % host in l)]

    _, view = t.sb('cat /workspace/npm/.npmrc /workspace/gradle/gradle.properties /etc/pip.conf /home/sandbox/.m2/settings.xml')
    t.check('the sandbox sees no real secret in its config files', not any(v in view for v in S.values()), view)

    # 71. npm publish: the token goes out in the Authorization header, only to its own host
    rc, out = t.sb('cd /workspace/npm && npm publish 2>&1 | tail -3')
    t.check('npm publish works', 'rpst-demo-pkg@1.0.0' in out, out)
    t.check('the registry got the real token', any('host=npm.test PUT' in l and 'auth=REAL' in l for l in reqs()))
    before = len(reqs('maven.test'))
    t.sb('cd /workspace/npm && npm publish --registry=https://maven.test/ 2>&1 | tail -3')
    t.check('the npm token marker toward another host reaches nobody', len(reqs('maven.test')) == before)

    # 72. pip: the password in the index URL binds to its host
    rc, out = t.sb('python3 -m venv /tmp/venv && /tmp/venv/bin/pip install --no-cache-dir rpstdemo 2>&1 | tail -3')
    t.check('pip install from the private index works', 'Successfully installed rpstdemo-1.0' in out, out)
    t.check('the index got the real password', any('host=pypi.test' in l and 'auth=REAL' in l for l in reqs()))

    # 74. Gradle: first refused, works after the approval of the password for gradle.test
    gradle = 'cd /workspace/gradle && GRADLE_USER_HOME=/tmp/gh gradle --no-daemon -q --console=plain resolve 2>&1 | tail -6'
    rc, out = t.sb(gradle)
    t.check('Gradle is refused before the approval', 'RESOLVED' not in out, out)
    t.check('the approval is queued for gradle.test', t.approve('gradle.test', 'password') == 1)
    rc, out = t.sb(gradle)
    t.check('Gradle resolves after the approval', 'RESOLVED lib-1.0.jar' in out, out)
    t.check('the repo got the real password', any('host=gradle.test' in l and 'auth=REAL' in l for l in reqs()))

    # 74. Maven: the password is declared, so it is a marker in the sandbox
    mvn = 'cd /workspace/mvn && mvn -B -q -U -Dmaven.repo.local=/tmp/m2repo validate 2>&1 | tail -3; ls /tmp/m2repo/com/rpst/parent/1.0/ 2>&1'
    rc, out = t.sb(mvn)
    t.check('Maven is refused before the approval', 'ERROR' in out, out)
    t.check('the approval is queued for maven.test', t.approve('maven.test', 'declared') == 1)
    rc, out = t.sb(mvn)
    t.check('Maven downloads the parent POM after the approval', 'ERROR' not in out and 'parent-1.0.pom\n' in out + '\n', out)
    t.check('the repo got the real password', any('host=maven.test' in l and 'auth=REAL' in l for l in reqs()))
    sys.exit(t.finish())
finally:
    t.down()
