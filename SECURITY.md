# Security

AGENTS-HQ runs entirely on localhost and requires a login. See `PRIVACY.md` for the
data-handling declaration. This file covers credential hygiene and the security model.

## Login account

- First login uses the default account documented in the README (`GEPD2` + a default password).
- The panel forces a password change on first sign-in: after logging in you are sent to a setup
  screen and cannot reach any page or API until you set a new password (username optional). The
  new password must be at least 8 characters and cannot be the shipped default.
- Change the account again anytime from Settings > Account.
- The account is stored hashed (pbkdf2) in `runtime/auth.json`, which is gitignored.

## Agent webhooks

The agent webhook servers (127.0.0.1:8763-8770) are not protected by loopback alone: a web page
open in your browser can send a cross-origin POST to localhost, and DNS rebinding can make it
same-origin. Every POST must therefore carry the per-install `X-AHQ-Token` (written by
`python3 setup_stack.py start` to the gitignored root `.env` as `AGENT_WEBHOOK_TOKEN`), use
`Content-Type: application/json` and a loopback Host. Rejected calls are logged as
`webhook_rejected` in the Event Log. Rotate the token by deleting its line from `.env` and running
`start` again; update the n8n Header Auth credential afterwards.

## Agent output is untrusted

Reports and threat-actor profiles carry text scraped from paste sites and leak forums, and the
LLM reads that text, so both its output and its tool calls are treated as attacker-influenced:

- The panel renders markdown through DOMPurify, and the CSP allows scripts from `'self'` only
  (no inline scripts or `on*` handlers anywhere in the templates).
- Report filenames from the LLM are confined to `reports/` (`tools/safe_write.py`).
- Agent-02 runs commands as argv only from an allowlist; anything else needs an operator `yes`.
- The website has no Docker socket and no write access to agent source code; operator settings
  are validated JSON in `runtime/config/`.
- Images are built without `.env`, `runtime/` or `.credentials` (see `.dockerignore`).

## Evidence (Agent-10)

Raw captures are hashed and timestamped before analysis; see the README (Agent-10). The RFC 3161
request sends only the SHA-256 of `manifest.json` to FreeTSA (https://freetsa.org/tsr). The
FreeTSA certificates used to verify replies are pinned by SHA-256 in `MANIFEST.txt`.

`capture.jsonl` is the only copy that keeps leaked `email:password` pairs unmasked (every other copy
masks the password, `tools/redact.py`), so `reports/evidence/` is sensitive: keep it on encrypted
storage and out of backups that are not encrypted.

## n8n encryption key

- Each install mints its own n8n encryption key into a gitignored root `.env`
  (`N8N_ENCRYPTION_KEY`), written by `python3 setup_stack.py start` and reused across restarts.
  `docker-compose.yml` no longer contains a key.
- `python3 setup_stack.py cleanup` rotates the key out when it wipes the n8n volume.

### History

An early version of `docker-compose.yml` shipped one shared n8n key. It was rotated to the
per-install scheme above and the repository history was rebuilt without it. Treat any key from a
clone made before that rebuild as compromised and let `setup_stack.py start` mint a new one.
