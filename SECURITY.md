# Governarr security, credential protection and recovery

## Reporting a vulnerability

Please do not open a public issue with exploit details, live credentials, or
unredacted configuration. Use the repository's private vulnerability reporting
feature under **Security** if available, or contact the repository maintainer
privately through their GitHub profile. Include the affected version, a
minimal sanitized reproduction, impact, and any suggested remediation. Do not
test against installations that you do not own or have authorization to test.

The current release is maintained on the default branch. Run a supported
release, retain private backups, and review the changelog before upgrading.
This is a self-hosted local network service; it is not designed for direct
public Internet exposure.

The following credential migration guidance originated with version 0.8.0 and
remains useful when upgrading from legacy installations.

## Before upgrading

1. Keep CONTROL_MODE=monitor, TDARR_CONTROL_VERIFIED=no, ALLOW_AUTO_INCREASE=no, MAINTENANCE_MODE=review and all verified maintenance/extra worker scopes disabled.
2. Back up the existing configuration privately. **Existing v0.6 or older backup files, stopped Docker containers and snapshots can contain plaintext credentials.** They are not automatically securely erased by this migration; protect them or rotate the source application keys after a successful upgrade if they may have been exposed.
3. Extract the fresh ZIP and run the upgrade from the Unraid terminal. Default appdata is /mnt/user/appdata/media-companion.

    cd /mnt/user/appdata
    unzip Governarr_Unraid_v0.8.0.zip
    bash /mnt/user/appdata/governarr-v0.8.0/upgrade.sh

The new image installs the cryptography dependency. The upgrade builds first, stops the previous container, encrypts and verifies integrations, UI password, Prometheus token and custom monitor settings, removes the corresponding plaintext assignments from .env and the two legacy plaintext integration files, then starts and health-checks the new container. It keeps an encrypted migration rollback record until health succeeds. A failed upgrade attempts to restore the original configuration. On success the old container is removed (its environment contains prior plaintext credentials).

## What is protected

- state/credentials.vault: AES-256-GCM with a random 256-bit key, fresh random 96-bit nonce per write, authenticated metadata and private permissions. Stores integration settings, complete custom monitors, sign-in password and Prometheus token.
- /mnt/user/appdata/media-companion-vault-key/: separate private directory containing the active master key. Directory 0700; key file 0600; runtime UID 99. **Back up the key separately from the appdata containing ciphertext.** Anyone obtaining both can decrypt the vault. Unraid root, authorized running app processes, a compromised host and previously made backups are outside this protection.
- Plaintext runtime environment: supported credentials and integration addresses are removed before the new Docker container is created. .env holds non-secret bootstrap settings only. The application rejects reintroduced migrated environment fields.
- Operational messages use generic network errors and redact known credentials. This is defense in depth, not a guarantee that arbitrary third-party text or historical database pages/backups never contain a credential. Don't put secrets in labels or titles.
- state/metrics.sqlite3: metrics and audit history are not encrypted. The audit records operation names/results, never passwords, tokens or passphrases.
- Portable backups contain credential configuration, not media, metrics, host policy, schedule or browser preferences. Backup passphrases use scrypt (N=131072, r=8, p=1) with a random 16-byte salt to derive an AES-256-GCM key. Choose a strong unique passphrase (at least 16 characters); loss means portable backup recovery is impossible.

## Security page and HTTPS

**v0.9.1:** Security → HTTPS & secure access can prepare, enable, trial-confirm, renew and disable a locally issued native HTTPS certificate without mounting a Docker socket. See HTTPS.md for the trust workflow and offline recovery. Existing host-supplied certificate/proxy configurations continue to take precedence. An HTTP installation stays HTTP until you explicitly activate the trial. The host-native script `enable-https.sh` is bundled for offline use; use either the GUI or host approach, not both.

After upgrade, check Security. It reports vault status, separate key placement, HTTP credential-bearing integrations, and security audit. Rotation and portable backup via the GUI require working HTTPS, current-password reauthentication, session and CSRF validation, and explicit confirmation. On HTTP these buttons remain disabled; the offline utility works immediately without sending a password over the network.

Do not publish the dashboard directly to the internet.

- **Native:** place a trusted full certificate chain and corresponding private key on Unraid (private key readable by container UID 99, not world-readable). In the non-secret .env, set UI_TLS_MODE=native, TLS_CERT_HOST_PATH=/path/to/fullchain.pem and TLS_KEY_HOST_PATH=/path/to/privkey.pem. Recreate the container. Use the certificate's matching DNS name and port 8788. TLS 1.2 minimum; certificate must be trusted in the browser. The unauthenticated internal health probe alone skips certificate validation, because it does not send credentials; actual outbound integration HTTPS requests use standard certificate verification. Renew your certificate and recreate the container after file replacement.
- **Trusted reverse proxy:** terminate HTTPS at your existing proxy; restrict direct HTTP backend access with loopback binding or firewall. Ensure proxy preserves Host and Origin. Set UI_TLS_MODE=proxy and use the HTTPS proxy address. Never expose the backend publicly. SESSION_COOKIE_SECURE=yes is a legacy proxy-mode selector if UI_TLS_MODE is absent. Native/proxy automatically use secure cookies. HTTPS in the browser does not encrypt separate HTTP requests from Governarr to other apps; configure trusted HTTPS for each supported integration.
- **Off:** default for migration if no prior secure-cookie setting. HTTP login and key changes still traverse the LAN unencrypted. Configure HTTPS promptly.

## Offline vault management

Use your actual installation path if different. The following defines a shell function for one interactive Unraid terminal session. No passwords are passed on the command line or environment. Stop Governarr for offline maintenance, especially restoration and administrative password/token changes. Select monitor/review and disable write interlocks before restoring.

    APP=/mnt/user/appdata/media-companion
    KEY="$APP-vault-key"
    BACKUPS=/mnt/user/secure-governarr-backups
    mkdir -p "$BACKUPS"
    chmod 700 "$BACKUPS"
    vaultctl() {
      docker run --rm -it --network none --user 0:0 --entrypoint python \
        --mount "type=bind,source=$APP,target=/config" \
        --mount "type=bind,source=$KEY,target=/vault-key" \
        --mount "type=bind,source=$BACKUPS,target=/backups" \
        local/governarr:0.8.0 /app/vaultctl.py \
        --state /config/state --env /config/.env --key-dir /vault-key "$@"
    }

Status: run vaultctl status.

Backup (unique filename; prompts twice for the passphrase):

    docker stop governarr
    vaultctl backup /backups/governarr-credentials-2026-12-26.encrypted.json
    docker start governarr

Rotate key:

    docker stop governarr
    vaultctl rotate
    docker start governarr

Restore (requires matching backup passphrase; existing credentials are replaced, so create a backup first if possible):

    docker stop governarr
    vaultctl restore /backups/governarr-credentials-2026-12-26.encrypted.json
    docker start governarr

If the original encryption key is lost or the vault is unreadable, use vaultctl restore /backups/FILENAME --recover-unreadable with an authenticated portable backup. The utility preserves old unreadable ciphertext, generates a new key and verifies the restored vault. Never delete the original key or vault to "fix" an error. Without the original key or a valid portable backup/passphrase, recovery requires re-entering credentials from the source apps.

Change login password or configure/disable the Prometheus bearer token without returning them to .env:

    docker stop governarr
    vaultctl set-password
    # OR: vaultctl set-prometheus-token
    docker start governarr

The commands prompt for credentials; entering a blank metrics token disables the exporter. Existing sessions expire when restarted.

## First verification after upgrade

Open your existing web UI, sign in, and check Security. Confirm vault encryption is active, the named apps remain configured, old credentials are not displayed, and no controls have unexpectedly activated. Create a portable encrypted backup through HTTPS or offline CLI before enabling automation.

## Schedule and manual recommendations

Server polls every 20 seconds by default (POLL_SECONDS), with CONTROL_CONFIRM_POLLS=3 and CONTROL_COOLDOWN_SECONDS=180. Four worker types are independently scheduled but share cooldown, with one verified adjustment at a time. **Apply saved schedule now** wakes the collector; no bypass of monitor mode, manual pause/zero, confirmations or cooldown. Save draft edits first. CPU rules from earlier versions are retained. Other types initially remain unmanaged; explicit zero is different from unmanaged. Independently verify each type before enabling its TDARR_*_VERIFIED flag and ordinary control interlocks. No GPU is assumed. Native Tdarr library schedules still apply. Review-only recommendations provide manual instructions and source application links when the configured URL can safely identify them.

## External API token

Security → External read-only API generates a dedicated 64-character token over HTTPS with password reauthentication. Copy it before saving: rotation immediately revokes the old token, and Governarr does not return saved credentials. Disable revokes the token. On LAN HTTP use the offline utility instead:

    docker stop governarr
    vaultctl set-api-token
    docker start governarr

Use a random 32–128 character URL-safe token (letters, numbers, underscores, hyphens); blank disables. Do not reuse credentials or enter API tokens in URLs. Without HTTPS the caller's bearer token crosses the LAN in plaintext. The JSON API is aggregate and read-only. See API.md.

Automation Studio policy and private SQLite timeline are persisted in state. Rules are allowlisted and cannot execute arbitrary code. Emergency pause blocks new governed outbound mutations including manual maintenance and notification tests; already-in-flight actions may finish. Provider payloads are limited to redacted operation events; unknown send outcomes are not resent.
