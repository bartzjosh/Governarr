# Native HTTPS — GUI setup
Governarr v1.0.1 includes a managed HTTPS switch in Security. This is independent of the integrations' own transport. Existing HTTP installations stay HTTP on upgrade; no public exposure, new port, DNS change or Docker socket is needed. This mode works for a private IPv4 LAN bind (10/8, 172.16/12, 192.168/16). Existing explicit host TLS/proxy settings take precedence. If you already have a trusted domain or internal reverse proxy, use that instead.

## Enable from Security
1. Upgrade to v1.0.1. Temporarily revoke active Tdarr and maintenance write grants in Control access. Schedules/settings are retained; you can re-authorize writes after verifying HTTPS.
2. Sign in as the original primary administrator (Owner), open Security → HTTPS & secure access, and toggle Enable HTTPS or choose Prepare certificate. Re-enter the owner password and confirm. Initial preparation on an existing HTTP session uses the existing unencrypted LAN connection; do it only on a trusted network. If you want to avoid sending your owner password over HTTP, use the offline helper described below.
3. Download only the public CA (`governarr-local-ca.cer`). The panel displays the fingerprint and relative CA path. From a trusted Unraid terminal, independently verify the SHA-256 digest of that exact file. For default appdata:
   `sha256sum /mnt/user/appdata/media-companion/state/managed-https/<certificate-id>/ca.cer`
   The actual ID and path appear in Security. If appdata is elsewhere, substitute your real directory. Compare the digest to the downloaded DER certificate using Windows PowerShell `Get-FileHash -Algorithm SHA256 .\governarr-local-ca.cer`. Compare hexadecimal digits ignoring colons or letter case; do not trust a certificate solely because a fingerprint shown over HTTP matches the HTTP download.
4. Import that verified **public** CA in the current user's Trusted Root Certification Authorities store on your client. On Windows, optionally use `certutil -user -addstore Root governarr-local-ca.cer`. Only import the exact verified CA. Never copy, upload or trust the server private key. The CA signing key is generated in memory only and never retained.
5. Click Activate HTTPS trial and confirm you imported the verified CA. Governarr exits its web server so Docker's existing unless-stopped restart policy restarts it, keeping the same IP and port. All sessions end. Follow the new URL displayed in Security (for example https://governarr.example.invalid:8788/#security). Do not bypass security warnings.
6. Sign in over trusted HTTPS, open Security and select Confirm HTTPS within **10 minutes** of the activation. The timer is persisted and continues across a container restart. If the trial expires or the trial certificate cannot be loaded, Governarr restores the previous transport (HTTP for a first enable; previous HTTPS for renewal) and restarts. Other API mutations are blocked during the trial. After confirmation, automatic HTTP downgrade is not allowed.
7. Review Control access and reauthorize the specific write permissions you need. Update Prometheus, external API consumers, bookmarks and any integrations that previously used the HTTP dashboard URL. The Unraid Docker WebUI label does not change dynamically; use the HTTPS link and normal bookmarks. It updates on the next installer-based container recreation.

## Renew or disable
The leaf certificate lasts 365 days (expiry and days remaining shown in Security). Prepare renewal while HTTPS is still valid; trust the new public CA separately, activate a trial and confirm. If unconfirmed, the previous HTTPS certificate is restored. Remove old CA trust from clients after switching. Disable the toggle only if you intentionally want the LAN HTTP service back. It requires reauthentication over the active managed HTTPS connection and revocation of active write grants. Re-enabling can reuse the prior valid CA. This disables HTTPS-only credential features until restored.

The app stores the managed TLS state under `state/managed-https.json` and certificates/private leaf keys under `state/managed-https/` with restricted permissions. Keep the private state out of ordinary open SMB shares. Never put these keys in chat, URLs or public backups. Old generated certificate bundles remain local for recovery; remove trust of superseded CAs from clients.

## Recover access locally
If the trial expires, wait for the container restart and return to the previous URL; first-time setup returns to HTTP. If confirmed HTTPS cannot be reached, run these commands from a trusted Unraid terminal. They intentionally disable managed native TLS even if the server cannot start, leaving other state untouched. Substitute your actual appdata path if different.

```bash
docker stop governarr
docker run --rm --network none --user 99:100 --entrypoint python \
  --mount type=bind,source=/mnt/user/appdata/media-companion/state,target=/state \
  local/governarr:1.0.1 /app/managed_tls.py reset
docker start governarr
```

Return to HTTP only on a trusted LAN; reconfigure HTTPS promptly. This does not modify externally supplied native TLS or proxy settings.

## Offline host-native setup alternative
The separate helper from the prior release is now bundled as `enable-https.sh`. It uses OpenSSL on Unraid, creates a one-time local CA and mounts cert/key via the existing container installer. Use it instead of the GUI if you prefer offline setup. From the installed appdata directory, while all write permissions are off:
```bash
bash enable-https.sh /mnt/user/appdata/media-companion
```
The helper checks the actual running v1.0.1 image, preserves the prior container for attempted rollback until verified startup, and prints a public CA path and fingerprint. Trust that CA on clients. The GUI labels host-native TLS as externally managed; renew that method using the same helper. Existing managed GUI HTTPS must be disabled first.
