# susu

CLI companion to interact with `susu` / `authsu`.

## Usage

### Pairing with the `authsu` MCP server

`authsu`'s MCP server never returns secrets (such as invitation codes or agent API keys) in plaintext—it seals them using HPKE (`SuiteX25519`) to a caller-supplied public key so secrets never pass through LLM inference or provider logs.

1. Generate an ephemeral X25519 key pair (stored locally with `0600` permissions, 30-minute TTL):

   ```bash
   susu keygen
   # prints the 44-character base64url publicKey
   ```

2. Pass that `publicKey` to the `authsu` MCP tool (e.g., `create_invitation`), which returns a `sealed` blob.

3. Decrypt locally without exposing plaintext to LLM stdout:

   ```bash
   # Write to a 0600 file and print only the path
   susu decrypt <sealed> --out ./invite.txt

   # Pass directly to a child process's environment (never hits disk; echoes are redacted)
   susu decrypt <sealed> --env SUSU_API_KEY -- sh -c 'curl -H "Authorization: Bearer $SUSU_API_KEY" ...'

   # Pipe directly to a child process's stdin (e.g., clipboard or secret manager)
   susu decrypt <sealed> --stdin -- wrangler secret put SUSU_API_KEY

   # Or run directly in your own interactive terminal (refused if stdout is piped)
   susu decrypt <sealed>
   ```

Ephemeral private keys are burned automatically once delivery succeeds (pass `--keep` to retain until TTL expiry).

To avoid copying a long sealed string around, save it first. `susu save` stores the sealed
secret for the key and prints a short ID (the same 44-character `publicKey`), which `susu decrypt`
accepts in place of the sealed secret:

```bash
ID=$(susu save <publicKey> <sealed>)
susu decrypt "$ID" --env SUSU_API_KEY -- sh -c '...'
```

### Approving privileged actions (step-up)

Some `authsu` admin actions need a human to approve them with a passkey. The server answers
such a request with `403 approval_needed` and an `approval_id`. Run:

```bash
susu approve <approval_id>
```

The CLI opens the approval page in your browser (and always prints the URL to stderr, so you
can open it yourself, or use `--no-browser`). The page shows exactly what the server stored,
and you approve it with your passkey. If the action returns a secret, the page only lets you
approve once this CLI confirms that the sealing key's private half is on this machine, so
run `susu keygen` first and pass that key in the original request. `susu approve` never
creates a key.

The outcome is always printed to **stdout** (progress and the URL go to stderr), so callers
that only read stdout, such as agents, see why the command ended:

| Exit | Meaning | stdout starts with |
|---|---|---|
| 0 | approved: retry the original request with the same `approval_id` | `approved:` |
| 1 | failed (for example the approval expired) or an error | `failed:` / error on stderr |
| 2 | usage error | |
| 3 | the admin rejected it | `rejected:` |
| 4 | nobody answered in time (`--timeout`, default 300 seconds) | `timeout:` |

The CLI holds no credentials. It runs a loopback server on `127.0.0.1` that only answers
requests carrying a one-time random token from the approval URL and the approval site's own
`Origin`. The site origin is fixed at build time (`https://susu.dev`); to develop against a
local frontend build with `SUSU_APPROVE_ORIGIN=http://localhost:3000 cargo build`.

## Development

```bash
make check   # fmt, clippy, rustdoc, unit + integration tests, 100% coverage
make ci      # check + cargo audit
```
