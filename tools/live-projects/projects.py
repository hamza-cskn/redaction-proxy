"""The projects the live-projects harness opens: where each one's clone is,
the services it needs (Docker Official Images only, on the network under the
names its config uses), the files a user would have written with their own
secrets (@@name@@ is a generated fake), the tools the sandbox needs on top of
its image, and the steps an agent would run.

A step is (label, shell command) and must exit 0; a ('serve', label, command,
probe) step starts a server in the background and then runs the probe until it
exits 0. Commands run in /workspace as the sandbox's user.

A step can say more than that it exits 0, in a third place: {'says': [...]} is
what it prints, {'body': [...]} what stands in the file that its curl writes
(-o); spaces don't count. {'again': True} is for a step that the project itself
fails now and then: it is tried once more, in every mode, and the table says so.
PROJECTS=file.json takes other projects, in the same
shape: repos.json has 220, for bench.py."""
import json, os

PG = 'postgres:18-alpine'
REDIS = 'redis:8-bookworm'
MYSQL = 'mysql:8.4'
MONGO = 'mongo:7.0'


def pg(user, db):
    return {'image': PG, 'environment': {'POSTGRES_USER': user, 'POSTGRES_PASSWORD': '@@db@@', 'POSTGRES_DB': db},
            'ready': ['pg_isready', '-q', '-h', '127.0.0.1', '-U', user, '-d', db]}


def redis(secret='redis'):
    return {'image': REDIS, 'command': ['redis-server', '--requirepass', '@@%s@@' % secret],
            'ready': ['redis-cli', '-a', '@@%s@@' % secret, '--no-auth-warning', 'ping']}


def curl(url, want='200', data=None, header=None):
    """A probe: the HTTP status of url matches want (a grep pattern)."""
    extra = ''
    if data is not None:
        extra += " -H 'Content-Type: application/json' -d '%s'" % data
    if header:
        extra += " -H '%s'" % header
    return ("c=$(curl -s -o /tmp/probe.out -w '%%{http_code}' %s '%s'); echo \"$c\" | grep -qx '%s' || { echo \"HTTP $c\"; cat /tmp/probe.out; false; }"
            % (extra, url, want))


VENV = 'python3 -m venv .venv && .venv/bin/pip install -q --disable-pip-version-check'

PROJECTS = {
    # Django + Postgres; host and password stand on lines of their own.
    'django-on-docker': {
        'repo': 'https://github.com/testdrivenio/django-on-docker',
        'services': {'db': pg('hello_django', 'hello_django_dev')},
        'secrets': {'db': 'alnum24', 'django': 'django50', 'stripe': 'stripe'},
        'files': {'.env.dev': 'DEBUG=1\nSECRET_KEY=@@django@@\nDJANGO_ALLOWED_HOSTS=\"localhost 127.0.0.1 [::1]\"\n'
                              'SQL_ENGINE=django.db.backends.postgresql\nSQL_DATABASE=hello_django_dev\nSQL_USER=hello_django\n'
                              'SQL_PASSWORD=@@db@@\nSQL_HOST=@@h_db@@\nSQL_PORT=5432\nDATABASE=postgres\nSTRIPE_SECRET_KEY=@@stripe@@\n'},
        'db_hosts': ['@@h_db@@:5432'],
        'steps': [
            ('install', VENV + ' -r app/requirements.txt'),
            ('migrate', 'cd app && set -a && . ../.env.dev && set +a && ../.venv/bin/python manage.py migrate --noinput'),
            ('serve', 'start', 'cd app && set -a && . ../.env.dev && set +a && exec ../.venv/bin/python manage.py runserver 127.0.0.1:8000',
             curl('http://127.0.0.1:8000/admin/login/')),
            ('write', 'cd app && set -a && . ../.env.dev && set +a && ../.venv/bin/python manage.py shell -c '
                      '"from django.contrib.auth.models import User; User.objects.create_user(\'rplive\', \'rplive@example.com\', \'pw-rplive\'); print(\'users\', User.objects.count())"'),
        ],
    },
    # Flask + Postgres + Redis, both as URLs in .env, and a mail password and a translator key.
    'microblog': {
        'repo': 'https://github.com/miguelgrinberg/microblog',
        'services': {'db': pg('microblog', 'microblog'), 'redis': redis()},
        'secrets': {'db': 'alnum24', 'redis': 'alnum24', 'flask': 'hex32', 'mail': 'alnum16', 'translator': 'hex32'},
        'files': {'.env': 'SECRET_KEY=@@flask@@\nDATABASE_URL=postgresql://microblog:@@db@@@@@h_db@@:5432/microblog\n'
                          'REDIS_URL=redis://:@@redis@@@@@h_redis@@:6379/0\nMAIL_SERVER=smtp.mailtrap.io\nMAIL_PORT=2525\n'
                          'MAIL_USERNAME=microblog\nMAIL_PASSWORD=@@mail@@\nMS_TRANSLATOR_KEY=@@translator@@\n'},
        'db_hosts': ['@@h_db@@:5432', '@@h_redis@@:6379'],
        'steps': [
            ('install', VENV + ' -r requirements.txt'),
            ('migrate', 'FLASK_APP=microblog.py .venv/bin/flask db upgrade'),
            ('serve', 'start', 'exec .venv/bin/gunicorn -b 127.0.0.1:5000 microblog:app', curl('http://127.0.0.1:5000/auth/login')),
            ('write', '.venv/bin/python -c "from app import create_app, db; from app.models import User; a = create_app(); a.app_context().push(); '
                      'u = User(username=\'rplive\', email=\'rplive@example.com\'); u.set_password(\'pw-rplive\'); db.session.add(u); db.session.commit(); '
                      'print(\'users\', db.session.scalar(db.select(db.func.count(User.id))))"'),
            ('redis', '.venv/bin/python -c "from app import create_app; a = create_app(); print(\'redis ping\', a.redis.ping())"'),
        ],
    },
    # Express + MongoDB (not supported by the proxy: expected to stop at the login).
    'node-express-boilerplate': {
        'repo': 'https://github.com/hagopj13/node-express-boilerplate',
        'services': {'mongodb': {'image': MONGO, 'environment': {'MONGO_INITDB_ROOT_USERNAME': 'app', 'MONGO_INITDB_ROOT_PASSWORD': '@@mongo@@'},
                                 'ready': ['mongosh', '--quiet', '-u', 'app', '-p', '@@mongo@@', '--eval', 'db.runCommand({ping: 1}).ok']}},
        'secrets': {'mongo': 'alnum24', 'jwt': 'alnum48', 'smtp': 'alnum20'},
        'files': {'.env': 'NODE_ENV=development\nPORT=3000\nMONGODB_URL=mongodb://app:@@mongo@@@@@h_mongodb@@:27017/node-boilerplate?authSource=admin\n'
                          'JWT_SECRET=@@jwt@@\nJWT_ACCESS_EXPIRATION_MINUTES=30\nJWT_REFRESH_EXPIRATION_DAYS=30\n'
                          'JWT_RESET_PASSWORD_EXPIRATION_MINUTES=10\nJWT_VERIFY_EMAIL_EXPIRATION_MINUTES=10\n'
                          'SMTP_HOST=smtp.mailtrap.io\nSMTP_PORT=587\nSMTP_USERNAME=boilerplate\nSMTP_PASSWORD=@@smtp@@\nEMAIL_FROM=support@yourapp.com\n'},
        'db_hosts': ['@@h_mongodb@@:27017'],
        'steps': [
            ('install', 'npm install --no-audit --no-fund --ignore-scripts'),
            ('serve', 'start', 'exec node src/index.js', curl('http://127.0.0.1:3000/v1/docs/', '[23]0[0-9]')),
            ('write', curl('http://127.0.0.1:3000/v1/auth/register', '201', '{"name":"rplive","email":"rplive@example.com","password":"pw-rplive1"}')),
        ],
    },
    # Express + Prisma + Postgres: Prisma's engines come from its own host.
    'node-express-realworld': {
        'repo': 'https://github.com/gothinkster/node-express-realworld-example-app',
        'services': {'db': pg('realworld', 'realworld')},
        'secrets': {'db': 'alnum24', 'jwt': 'alnum48'},
        'files': {'.env': 'DATABASE_URL=postgresql://realworld:@@db@@@@@h_db@@:5432/realworld?schema=public\nJWT_SECRET=@@jwt@@\nNODE_ENV=production\n'},
        'db_hosts': ['@@h_db@@:5432'],
        'steps': [
            ('install', 'npm ci --no-audit --no-fund'),
            ('generate', 'npx prisma generate'),
            ('migrate', 'npx prisma migrate deploy'),
            ('build', 'NX_DAEMON=false NX_NO_CLOUD=true npx nx build api --skip-nx-cache'),
            ('serve', 'start', 'set -a && . ./.env && set +a && exec node dist/api/main.js', curl('http://127.0.0.1:3000/api/tags')),
            ('write', curl('http://127.0.0.1:3000/api/users', '20[01]', '{"user":{"username":"rplive","email":"rplive@example.com","password":"pw-rplive"}}')),
        ],
    },
    # Go (gin, gorm) + MySQL + Redis; the passwords are INI keys of their own.
    'go-gin-example': {
        'repo': 'https://github.com/eddycjy/go-gin-example',
        'services': {'mysql': {'image': MYSQL, 'environment': {'MYSQL_ROOT_PASSWORD': '@@mysqlroot@@', 'MYSQL_DATABASE': 'blog',
                                                               'MYSQL_USER': 'blog', 'MYSQL_PASSWORD': '@@mysql@@'},
                               'volumes': ['@@ws@@/docs/sql:/docker-entrypoint-initdb.d:ro'],
                               'ready': ['mysql', '-h', '127.0.0.1', '-ublog', '-p@@mysql@@', '-e', 'select count(*) from blog.blog_auth']},
                     'redis': redis()},
        'secrets': {'mysql': 'alnum24', 'mysqlroot': 'alnum24', 'redis': 'alnum24', 'jwt': 'alnum32'},
        'edit': {'conf/app.ini': [('JwtSecret = 233', 'JwtSecret = @@jwt@@'), ('User = root', 'User = blog'),
                                  ('Password = rootroot', 'Password = @@mysql@@'), ('Host = 127.0.0.1:3306', 'Host = @@h_mysql@@:3306'),
                                  ('Host = 127.0.0.1:6379\nPassword =', 'Host = @@h_redis@@:6379\nPassword = @@redis@@')]},
        'tools': ['COPY --from=golang:1.26-bookworm /usr/local/go /usr/local/go', 'ENV PATH=/usr/local/go/bin:$PATH'],
        'db_hosts': ['@@h_mysql@@:3306', '@@h_redis@@:6379'],
        'steps': [
            # Its vendor/ has Unknwon/com for unknwon/com: it builds on a case-insensitive disk only.
            ('build', 'go build -mod=mod -o /tmp/blog .'),
            ('serve', 'start', 'exec /tmp/blog', curl('http://127.0.0.1:8000/swagger/index.html')),
            ('read', "T=$(curl -s -d username=test -d password=test123 http://127.0.0.1:8000/auth | sed -n 's/.*\"token\":\"\\([^\"]*\\)\".*/\\1/p') && test -n \"$T\" && "
                     "curl -s \"http://127.0.0.1:8000/api/v1/tags?token=$T\" | tee /dev/stderr | grep -q '\"code\":200'"),
        ],
    },
    # Spring Boot + Postgres: the JDBC URL holds no password.
    'spring-petclinic': {
        'repo': 'https://github.com/spring-projects/spring-petclinic',
        'services': {'db': pg('petclinic', 'petclinic')},
        'secrets': {'db': 'alnum24'},
        'files': {'.env': 'SPRING_PROFILES_ACTIVE=postgres\nPOSTGRES_URL=jdbc:postgresql://@@h_db@@:5432/petclinic\nPOSTGRES_USER=petclinic\nPOSTGRES_PASS=@@db@@\n'},
        'tools': ['COPY --from=maven:3-eclipse-temurin-21 /opt/java/openjdk /opt/java/openjdk',
                  'ENV JAVA_HOME=/opt/java/openjdk PATH=/opt/java/openjdk/bin:$PATH'],
        'db_hosts': ['@@h_db@@:5432'],
        'steps': [
            ('build', './mvnw -B -q -DskipTests -Dcheckstyle.skip -Dspring-javaformat.skip=true package'),
            ('serve', 'start', 'set -a && . ./.env && set +a && exec java -jar target/*.jar', curl('http://127.0.0.1:8080/owners?lastName=')),
        ],
    },
    # Laravel 8 + MySQL; composer's packages come from GitHub.
    'laravel-realworld': {
        'repo': 'https://github.com/alexeymezenin/laravel-realworld-example-app',
        'services': {'mysql': {'image': MYSQL, 'environment': {'MYSQL_ROOT_PASSWORD': '@@mysqlroot@@', 'MYSQL_DATABASE': 'realworld',
                                                               'MYSQL_USER': 'realworld', 'MYSQL_PASSWORD': '@@mysql@@'},
                               'ready': ['mysql', '-h', '127.0.0.1', '-urealworld', '-p@@mysql@@', '-e', 'select 1']}},
        'secrets': {'mysql': 'alnum24', 'mysqlroot': 'alnum24', 'appkey': 'laravelkey', 'jwt': 'alnum64', 'awsid': 'awsid', 'awssecret': 'awssecret',
                    'pusher': 'hex20'},
        'copy': {'.env': '.env.example'},
        'edit': {'.env': [('APP_KEY=base64:rNT34mzgSxSv5YD9xGiz/JZNKlBDLypPnPKSKlgAhPU=', 'APP_KEY=@@appkey@@'),
                          ('JWT_SECRET=YR2GbnNRmORcPhNvgaYWqxdP8FuUL8lNBdHDcCbYpnYYj0lNMP9DfjWDFYH4o24F', 'JWT_SECRET=@@jwt@@'),
                          ('DB_CONNECTION=sqlite', 'DB_CONNECTION=mysql'), ('DB_HOST=127.0.0.1', 'DB_HOST=@@h_mysql@@'),
                          ('DB_USERNAME=root\nDB_PASSWORD=', 'DB_DATABASE=realworld\nDB_USERNAME=realworld\nDB_PASSWORD=@@mysql@@'),
                          ('AWS_ACCESS_KEY_ID=', 'AWS_ACCESS_KEY_ID=@@awsid@@'), ('AWS_SECRET_ACCESS_KEY=', 'AWS_SECRET_ACCESS_KEY=@@awssecret@@'),
                          ('PUSHER_APP_SECRET=', 'PUSHER_APP_SECRET=@@pusher@@')]},
        'tools': ['RUN apt-get update && apt-get install -y --no-install-recommends php8.2-cli php8.2-mysql php8.2-xml php8.2-mbstring php8.2-curl '
                  'php8.2-zip php8.2-sqlite3 php8.2-bcmath unzip && rm -rf /var/lib/apt/lists/*',
                  'COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer'],
        'db_hosts': ['@@h_mysql@@:3306'],
        # Composer downloads each package as a zip from GitHub.
        'registries': ['api.github.com', 'codeload.github.com'],
        'steps': [
            # The lock is from PHP 8.0 days; facade/ignition in it doesn't run on 8.2.
            ('install', 'composer update --no-interaction --no-progress -W --no-security-blocking'),
            ('migrate', 'php artisan migrate --force'),
            ('serve', 'start', 'exec php artisan serve --host=127.0.0.1 --port=8000', curl('http://127.0.0.1:8000/api/articles', header='Accept: application/json')),
            # The web group encrypts the session cookie with APP_KEY, and decrypts the one sent back.
            ('encrypt', "rm -f /tmp/jar; a=$(curl -s -o /tmp/probe.out -c /tmp/jar -w '%{http_code}' http://127.0.0.1:8000/); "
                        "b=$(curl -s -o /dev/null -b /tmp/jar -w '%{http_code}' http://127.0.0.1:8000/); "
                        "grep -q laravel_session /tmp/jar && [ \"$a$b\" = 200200 ] || { echo \"HTTP $a $b\"; head -c 800 /tmp/probe.out; false; }"),
            ('write', curl('http://127.0.0.1:8000/api/users', '20[01]', '{"user":{"username":"rplive","email":"rplive@example.com","password":"pw-rplive"}}',
                           'Accept: application/json')),
        ],
    },
    # Rails 8 + Postgres + Redis, settings in .env (dotenv-rails).
    'codetriage': {
        'repo': 'https://github.com/codetriage/CodeTriage',
        'services': {'db': pg('triage', 'triage_development'), 'redis': redis()},
        'secrets': {'db': 'alnum24', 'redis': 'alnum24', 'devise': 'hex64', 'ghsecret': 'hex40', 'ghtoken': 'ghp', 'sendgrid': 'sendgrid',
                    'skb': 'hex64'},
        'copy': {'config/database.yml': 'config/database.example.yml'},
        'files': {'.env': 'DATABASE_URL=postgres://triage:@@db@@@@@h_db@@:5432/triage_development\nREDIS_URL=redis://:@@redis@@@@@h_redis@@:6379/0\n'
                          'DEVISE_SECRET_KEY=@@devise@@\nSECRET_KEY_BASE=@@skb@@\nGITHUB_APP_ID=Iv1.8a61f9b3a7aba766\nGITHUB_APP_SECRET=@@ghsecret@@\n'
                          'GITHUB_API_KEY=@@ghtoken@@\nSENDGRID_USERNAME=apikey\nSENDGRID_PASSWORD=@@sendgrid@@\n'},
        'tools': ['RUN apt-get update && apt-get install -y --no-install-recommends libpq-dev libyaml-dev libffi-dev && rm -rf /var/lib/apt/lists/*',
                  'COPY --from=ruby:4.0-bookworm /usr/local /usr/local'],
        'db_hosts': ['@@h_db@@:5432', '@@h_redis@@:6379'],
        'timeout': 900,  # a bundler that falls back to the full index takes hours
        'steps': [
            ('install', 'bundle config set --local path vendor/bundle && bundle config set --local without production && bundle install --jobs 8 --quiet'),
            ('migrate', 'bin/rails db:schema:load'),
            ('serve', 'start', 'exec bin/rails server -b 127.0.0.1 -p 3000', curl('http://127.0.0.1:3000/')),
            ('write', 'bin/rails runner "User.create!(github: %q(rplive), email: %q(rplive@example.com), password: %q(pw-rplive-123)); puts User.count"'),
        ],
    },
}

if os.environ.get('PROJECTS'):
    PROJECTS = json.load(open(os.environ['PROJECTS']))
