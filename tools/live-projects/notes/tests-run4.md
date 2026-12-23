# Projects that open but whose own tests fail behind the proxy (run 4, 51388167428, 24 of 80)

Read from the tails only (2 KB each); causes with "?" are guesses to check in the full log.
Mostly 1 to 6 tests of a project's hundreds: bat 2 of 337, laravel-io 3 of 501, sqlpage 1 of 97, rustapi 1 of 40, epic-stack 6 of 56, bee-queue 1.

- PII in test data (parked by the user): bat, djangogirls, rustapi (e-mail), healthchecks (phone), python-stdnum (IBAN, CCC), validator-js?
- a secret in test data that the test computes with or compares: gemstash (Basic), gin-boilerplate, golang-gin-realworld-example-app, fastapi-boilerplate (JWT?), tortoise-orm (DSN in tests/backends/test_db_url.py), sqlc?, sqlpage?, trurl?, mirotalk?
- archives held back: ripgrep (tests/data/sherlock.zst and others, include_bytes!)
- a request to a host that isn't open or doesn't exist, and the test counts on how it fails: bee-queue (fakedomain.example.com:6379), node-express-boilerplate (email-server:587?), dbmate (redacted host), laravel-io (api.pwnedpasswords.com)
- lint: dotenv (quotes around a marker?)
- unknown: epic-stack, git-bug (TestGitRepoFetchLocalState), ninja (Jobserver.ParseMakeFlagsValue)
