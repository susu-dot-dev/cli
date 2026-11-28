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

## Development

```bash
make check   # fmt, clippy, rustdoc, unit + integration tests, 100% coverage
make ci      # check + cargo audit
```
