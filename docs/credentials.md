# Claude's credential

The proxy holds the credential Anthropic accepts. The agent holds a dummy
of the same kind, and the proxy replaces it on every request to the LLM
endpoint (D-19). The launcher takes the real one from the macOS keychain
(service `redactproxy`) and hands it to the proxy as a Compose secret; it
is never written to a file on the host.

| | Subscription | API key |
|---|---|---|
| Keychain account | `claude-oauth-token` | `anthropic-api-key` |
| Proxy flag | `-oauth-token-file` | `-api-key-file` |
| Sent to Anthropic as | `Authorization: Bearer …` | `X-Api-Key: …` |
| Dummy in the agent | `CLAUDE_CODE_OAUTH_TOKEN` | `ANTHROPIC_API_KEY` |

With both in the keychain, the subscription's token is used.

## The sandbox's login

The sandbox has a login of its own to the subscription. Claude Code's
login on the host is not read or changed, and removing the sandbox's
token from the keychain ends its access alone.

`redactproxy login` gets it; a first `redactproxy launch` without any
credential runs it by itself when a user is at the terminal:

1. It runs `claude setup-token` in a container of the agent's base image,
   on the user's terminal. Claude Code shows a link; the user signs in and
   pastes the code. The token it then shows is valid for one year.
2. The user pastes that token once, without echo.
3. The launcher keeps it in the keychain.

When the token expires, `redactproxy login` again.

## What was checked

- Claude Code with the dummy token is a subscription client: it sends
  `Authorization` and the `oauth-2025-04-20` beta, and asks the LLM
  endpoint for `/v1/messages` only (Claude Code 2.1.311 and 2.1.319).
- `make e2e` with `REDACTPROXY_E2E_SUBSCRIPTION=1` and Claude Code's image:
  every request reaches the fake Anthropic with the proxy's token, never
  the dummy.

## Known limits

- **The user pastes the token.** The launcher doesn't read it off Claude
  Code's screen.
- **Not yet run against Anthropic with a real token**, and Claude Code's
  interactive mode has not been tried inside the sandbox with a
  subscription; only `claude -p` against the fake.
- **Finding the kind of client.** The proxy adds no beta header: a client
  that doesn't send `oauth-2025-04-20` itself gets Anthropic's refusal.
