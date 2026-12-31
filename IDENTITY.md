# Users, sign-in and API permissions

Users & API is available to the original primary administrator (Owner). User passwords use salted scrypt hashes, API keys are hashed and shown once, and identity records live in the encrypted credential vault. User changes revoke that user's sessions. The primary account retains the existing vault-based break-glass password and cannot be removed through the GUI.

| Role | Authority |
|---|---|
| Viewer | Read local dashboards, reports, queues and observations; no privileged API or integration credential access. |
| Operator | Viewer plus individually authorized maintenance actions and apply saved schedule (no new control grants or policy editing). |
| Administrator | Edit integrations, policies and infrastructure settings; use authorized actions. Owner-only identity/security operations remain restricted. Creating or extending write grants requires the primary owner password. |
| Owner | Original primary administrator; manage additional users, scoped API keys, recovery and security, as well as control access. |

The role is checked on the server on each authenticated request. Read-only external API keys do not confer a web session or action rights.

## Sign-in
Remember me chooses a seven-day cookie and server-side session, rather than a browser session cookie with normal server expiry. An application restart still invalidates both. Sign out to revoke the session. Use HTTPS, even on a LAN; browser cookies and credentials sent over plain HTTP are not encrypted.

## Recover the primary administrator password
Enable native TLS or an HTTPS reverse proxy as described in SECURITY.md. In Users & API → Recovery, configure an SMTP relay with STARTTLS or implicit TLS, the sender, your recovery address and SMTP credentials. A Gmail account with eligible app-password support or an existing provider may be available without a separate paid service: for Gmail use smtp.gmail.com:587 (STARTTLS) or :465 (SSL), and an app password where supported. Follow provider limits and policies. Verify the emailed one-time enrollment code before enabling recovery. On Forgot password, request a reset with the enrolled address, enter the received code and a new password. Reset codes expire after 15 minutes; attempts are limited; reset invalidates all web sessions. There is no reliable universal free SMS delivery, so SMS is not implemented. If email is unavailable, use the offline vaultctl recovery procedure. Preserve your separately stored vault key and encrypted backup. No plaintext email secrets are returned by the UI.

## Optional Plex sign-in
Configure Plex with its own API token first. In Recovery, explicitly link the primary account using the configured token. Governarr retrieves the exact Plex account ID, not a claimed username. Thereafter the login page offers Plex sign-in using Plex's PIN authorization. Open the Plex sign-in page and return to Continue after granting authorization; only the previously linked exact account ID can authenticate. The returned authentication token is not persisted. This is for the linked owner only; it does not authorize all users of your Plex server. Local login remains available. Use HTTPS and avoid a public exposure. Unlink at any time.

## API permission levels
Use **Users & API → API keys** over HTTPS to create separate expiring keys. Select a preset or any subset of six scopes. Choose 7, 30, 90 or 365 days. Authentication uses Authorization: Bearer TOKEN or X-API-Key. Copy the key once; revoke and recreate it rather than recovering cleartext. Full read-only is all scopes; no API key can write to apps, change settings or impersonate a user. See API.md for routes. Existing legacy all-read token remains under Security for compatibility; revoke it if you no longer need it. Prometheus metrics use their existing separate token.
