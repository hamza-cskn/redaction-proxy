# Database support: login for the application in the sandbox

Last updated: 2026-12-24. Postgres, Redis and MySQL/MariaDB logins are written (PR #7, 2026-12-09). SQL Server and MongoDB are not there.
The scenario numbers are the numbers in `docs/use-cases.md`.

## 1. Decisions

The user's decisions, 2026-12-07:

- **The agent's queries to the database are not our job.** The way we suggest to the user is the user's own MCP server. We don't write MCP servers and we don't manage them.
- **We support only the application that runs in the sandbox:** the application's own connection, migrations, integration tests (54-56, 111).
- **For now the proxy does only the login.** The password doesn't get into the sandbox. What comes after the login passes as it is; results are not hidden.
- **Hiding results is postponed** (section 5).
- **Not much abstraction.** Code that is really common can be shared (marker resolving, host binding, approval, TLS). The protocol-specific part is written and optimized for that database; there is no layer that pushes all of them into one mould.

## 2. What was written

When the application connects with `DATABASE_URL=postgres://app:__redacted_password_x__@db.internal:5432/app`, the proxy does the login itself with the real password and passes what comes after as it is. The password never gets into the sandbox. The user opens the database with one command: `allow localhost:5432`, `allow db.internal:5432` (below). Usage and limits are in `docs/opencode.md`, in each database's own section.

- **Postgres** (`internal/postgres`): the proxy logs in to the server with SCRAM-SHA-256. It answers a server that wants the password in clear or with MD5 only over TLS with a verified certificate. `make live-pg`.
- **Redis** (`internal/redis`): the real password is put in place of the marker in `AUTH` and `HELLO ... AUTH`. It goes to a bound or approved host on a connection without TLS too, because internal Redis servers mostly have no TLS (the user's decision, 2026-12-07). If the password shows up in replies, the connection is closed (`CONFIG GET requirepass`). `make live-redis`.
- **MySQL and MariaDB** (`internal/mysql`): the client doesn't send the password, it sends its scramble with the nonce. The proxy recognizes the marker from its scramble and gives the server the scramble of the real password. If `caching_sha2_password` wants the password itself, it is given only inside TLS, even if the certificate isn't verified (the user's decision, 2026-12-08). `COM_CHANGE_USER` doesn't work. `make live-mysql`.
- **A database on the user's computer** (`internal/database`, 2026-12-24): at the project's first opening, the addresses in the files are asked about in one question, with the files they stand in (Enter means no). A yes, or an `allow localhost:5432` typed later, opens it. No database opens by itself; what a file says opens nothing. In the sandbox too the application connects to `localhost:5432`: a small program in the sandbox listens on that port and gives the connection to the proxy, the proxy does the login, and the launcher connects to the port on the user's computer. Only that port and only the database's protocol are opened. The launcher knows itself which port is open; it doesn't ask the proxy. The database can also be started later. `"databases": ["localhost:5432"]` in the policy does the same without a command. Details: `docs/network.md`, "A database on the user's computer".
- **A database on another server** (2026-12-24): it is opened with the same command (`allow db.dev.example.com:5432`), no policy file is needed. Only that port and only that database's protocol are opened; the host's HTTPS and its other ports stay closed. The port must be 5432, 3306 or 6379; for another one, it must have been named at the first opening, or the policy needs `"databases": ["db.dev.example.com:6543"]`. If the name leads to the proxy itself, to the Docker host or to a cloud's metadata address, no connection is made. The old way (`allow` and `uninspected`) stays, but it opens every port and every protocol of the host.
- **Common part** (`internal/dblogin`): marker resolving, host binding and approval. The protocol-specific code is in each database's own package.
- **Binding the password to the host:** the URL form (`postgres://`, `redis://`, `mysql://`), the form of Go's MySQL driver (`app:...@tcp(host:3306)/db`) and the `Host=...;Password=...` / `Server=...;Pwd=...` form bind. `DB_HOST` and `DB_PASSWORD` on separate lines bind too, as do `host` and `password` in the same object, but only for a database login (`store.Login`, 2026-12-23). So does a password that the same file shows by its name (`POSTGRES_PASSWORD=...` and `postgres://app:${POSTGRES_PASSWORD}@host/db`; in a compose file the value comes from the `.env` beside it). If the sandbox wrote the address or one of these lines, nothing binds. What stays in doubt (two hosts, two values, separate files) asks for approval once at the first login, as before.

## 4. Known costs

- **The data in the database enters the sandbox in clear.** If the agent writes a script and prints the table to the screen, the rows go to the model. In the request that goes to the LLM, only the values that the store knows are masked. The README and `docs/opencode.md` say this openly: a development or test database is connected to the sandbox, one with real customer data is not.
- **The database user decides the permissions.** The proxy doesn't look at SQL; the agent does everything that user can do, `DROP TABLE` included.
- **A marker in a query doesn't turn back into the real value.** If the application writes an API key from `.env` to a table, the marker is written to the table.
- **Whatever runs on `localhost` at that moment is reached.** What is opened is the port: if another project's database is open on the same port today, the sandbox connects to it and can try the passwords it knows itself (`postgres:postgres`).
  The password, though, is tied to the port: a password that stands beside `localhost:15433` in a file doesn't go to `localhost:5432` without asking.
- **The compose service's name (`db`) doesn't work.** The sandbox isn't on the compose network. For a service with a published port, `.env` has to say `localhost`.
- **Some client settings are refused:** `channel_binding=require`, a client that accepts only SCRAM, a connection that gives its own `sslrootcert` file (this form of 54).
- **A connection over port-forward and `ssh -L`** (57, 120) is not solved: it doesn't arrive at the gateway as Postgres.

## 5. Postponed: hiding results

**Why it was postponed:** The application reads the result. If `password_hash` arrives as a marker, the login test doesn't pass; if an e-mail address arrives as a marker, the application can't send mail. Putting a hidden value back in a query, binary results and COPY also need their own code. Detectors don't catch data without a form, such as names and addresses, anyway, and an agent that can write SQL gets past the hiding too (`select reverse(email)`).

**If it is reopened:** the options are in the first version of this file (git history, "docs: Postgres face design and the decisions it needs").

## 6. What is next

- **MongoDB.** The user wants it. First a single-server `mongodb://` (in Docker), Atlas and replica sets later. We are waiting for the user to say which one to start with.
- **SQL Server.** The biggest job. If there is a request.
- **`COM_CHANGE_USER`** (MySQL): a known gap, a KNOWN GAP in `make live-mysql`.

Only Docker Official images are used in tests. For each database, `docs/use-cases.md` and "Known limits" in `docs/opencode.md` are updated.
