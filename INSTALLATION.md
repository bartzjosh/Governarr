# Governarr v1.0.1 — Infrastructure & media operations

## What’s new in 1.0.1

- Control access now supports staged permission changes. Choose multiple control levels and review the full draft before entering the primary administrator password once. The server validates all changes before saving them atomically. Live verification and immediate emergency revocation remain separate.

## Features introduced in 1.0.0

- **Operations workspace:** distributed outbound-only Linux agents, bounded Docker visibility and scoped manual restarts, trusted read-only UniFi API, encrypted backup/isolated recovery, policy checkpoints and section restore, public GitHub release tracking and maintenance/dependency planning, scheduled reports, sampled media analytics, declarative metric widgets and disabled rule templates, per-user dashboard profiles, optional public status and audit log.
- **Authentication:** optional local authenticator TOTP, replay protection, explicit OIDC subject mapping to existing local non-owner accounts (provider-hosted passkeys and MFA), and local owner recovery. No native WebAuthn/passkey enrollment.
- **Mobile:** installable manifest and network-only service worker. No offline cache of authenticated content.
- Existing Grafana/Prometheus, local Ollama advisory, incident correlation and full verified automation remain available. Agents can feed fresh role-based metrics into automation rules.
- Read PLATFORM.md before enabling write capabilities. No new container is required for core features; remote agents are separate optional installs. All new write scopes are off by default.

## Included from 0.9.1

- **Security → HTTPS & secure access:** owner-controlled enable/disable switch, certificate preparation and public CA download, fingerprint and expiry, ten-minute confirmation/rollback trial, renewal and offline recovery. Existing HTTP installations remain unchanged until explicitly enabled. Existing host native TLS or trusted reverse proxy takes precedence. Managed native HTTPS preserves verified control safeguards and never mounts the Docker socket. See [HTTPS.md](HTTPS.md).
- The optional host-native helper is included as `enable-https.sh` for users who prefer offline setup. Do not combine the two methods.
- Health checks and upgrade handling follow the actual saved transport.

## Included from 0.9.0

- **Control access:** explicit read-only, manual and automatic permissions, independent verified worker types, a guided real write/readback for selected-node Tdarr, and individually scoped maintenance grants. You no longer need to edit bootstrap flags to authorize supported single-node operations. See [CONTROL_ACCESS.md](CONTROL_ACCESS.md).
- **Users & API:** local Viewer, Operator and Administrator accounts; primary owner stays independent. Generate individual expiring read-only API keys with permission presets and custom scopes. Optional Plex owner sign-in and verified email recovery over HTTPS; Remember me extends the in-memory session. See [IDENTITY.md](IDENTITY.md) and [API.md](API.md).
- **50 additional integrations:** 18 native read-only API/exporter adapters and 32 endpoint monitors with optional custom numeric JSON telemetry. See [COMMUNITY.md](COMMUNITY.md). These extend monitoring beyond Unraid; this installer still targets the existing Unraid deployment.
- **Infrastructure studio:** service topology, sampled availability, latency/P95, incidents and snoozes, storage and download views, bounded Plex metadata report, version expectations, CSV reports, configuration export, local Ollama advisory and API preview. See [INFRASTRUCTURE.md](INFRASTRUCTURE.md).

**Upgrade from v0.8:** Ensure all control is off before installing; existing .env and encrypted credential vault are preserved. The first guided authorization replaces legacy bootstrap write grants with explicitly scoped GUI grants. Review Control access after upgrading. Do not turn on automatic workers until the selected node has been verified.

## Previous release (0.8.0)

- All browser confirmation and rename prompts use theme-aware, accessible in-app dialogs. Native browser permissions remain controlled by the browser.
- Schedule saves no longer contend with telemetry collection. Evaluation requests are queued/coalesced, and a status line reports running, queued, completed, last completion and estimated next check. If verified worker control is currently writing a limit, a save waits for readback to prevent stale policy writes. Saving already queues a fresh evaluation.
- Action Center recommendation hides: 1/6/12 hours, 1/3 days, 1 week, 30/90 days, or Always. Per-browser persistent list with individual and bulk restoration. Hidden recommendations do not appear in visible recommendation bulk fixes or trigger browser recommendation alerts. Underlying server checks and independent maintenance proposals are unchanged.
- Optional external read-only API at /api/v1/; dedicated encrypted API token, documented resources and rate limiting. See API.md.

## Included from 0.7.0

- **Automation → Tdarr CPU worker schedule:** server-persisted weekly rules, minute-resolution times, days, all-day/overnight windows, priority, enable toggles, optional fallback, IANA timezone, weekly preview, current/next windows, import/export, and schedule-aware recommendations. Preset in America/Chicago (or valid configured TZ) uses 4 workers every day 01:00–06:00; 2 on weekends and evening 18:00–01:00; weekday daytime uses existing maximum. Every ceiling is capped by MAX_WORKERS and may be reduced by workload protections. The existing control verification, pause, cooldown and automatic-increase interlocks remain in place.
- **Alignment:** matched control sizes, primary-button margin correction, one collapse control per long-list card, consistent Automation card headers, aligned integration action rows.
- **Themes:** quick selector, follow system, ten preset palettes and a fully custom palette, theme styling on sign-in and dashboard, preset-copy and reset buttons.
- **Integration addresses:** enter a bare LAN host or IP and add common port automatically; explicit ports are retained; new direct base URLs are cleaned of pasted UI paths/query/fragment. Existing URLs and explicit hostname-only reverse proxies are preserved. Exporter paths and notification/custom endpoint paths are not stripped. Docker's actual mapped ports may differ. No guessing secrets or scanning networks.
- **NeXroll and Agregarr:** optional masked API keys; authenticated read-only external status/counts and collections probes where supported. Use a NeXroll read-only key. With no key, reachability-only behavior remains. Live credentials/version compatibility must be verified.

Scheduling is enabled for recommendations with the preset on first start unless you disable or edit it. In 0.9, choose Automatic control and Allow automatic increases in Control access after guided verification. The older .env flags apply to legacy or independently verified fleet deployments only. Do not use both Tdarr's own worker scheduler and Governarr auto control simultaneously: conflicting changes can suspend the controller. The controller makes gradual verified adjustments with cooldown, not instantaneous hard jumps.

**Security release:** AES-256-GCM authenticated credential vault, automatic migration of built-in/custom integration settings, sign-in password and Prometheus token, no runtime Docker env secrets, separate private key directory, offline recovery, passphrase-encrypted credential backups, key rotation, native TLS or trusted proxy mode, transport warnings and security activity. See **SECURITY.md** before upgrading. Existing files and backups outside Governarr are not securely erased by migration.

**Worker scheduling:** four independent worker types, current-day/time marker, immediate saved-schedule evaluation, per-type verification and shared cooldown. CPU-only schedules remain compatible; other worker types start unmanaged. Manual instructions and source app links are available for recommendations requiring intervention. Empty/unavailable proposal lists no longer show a stale collapse count.

## Included improvements from 0.5.0

- New icon, favicon, distinct navigation symbols, compact integration buttons and searchable Help (all bootstrap fields).
- Ten built-in themes, automatic system theme, and custom colors; density, decimal/binary capacity and network units, precision, and clock. Dashboard section/card drag-and-drop ordering, display names, visibility, columns, presets, extra current readings and history widgets; navigation labels; remembered section collapses. Browser-local preferences, separate from server permissions.
- Events: severities (including Errors only), source, dates, text, pagination and filtered CSV export. Separate maintenance audit and recent browser activity views with CSV; the latter is session-local, not a full persistent debug logger. Historical range/date/group CSV. Nonblocking activity panel and real/indeterminate progress indicators.
- Read-only additional service connectors for Bazarr, Home Assistant, Tunarr, Prometheus, Grafana, Ollama, Open WebUI, and availability probes for Threadfin, Maintainerr, Profilarr. Custom read-only HTTP monitors with optional numeric JSON field. Additional API versions and authentication modes require live compatibility verification.
- Optional Tdarr multi-node visibility and reported Pro-related node context only. The existing single exact-node control gate remains intact. No paid features unlocked.
- Notification tests for Discord, Slack, Pushbullet, Pushover, Telegram and ntfy; browser alerts for new warnings/critical recommendations while open (native notification requires HTTPS or localhost). Direct destinations are explicit test-only, not automatic routing.
- Recommendation severity and category controls. No new destructive actions or automatic write permissions activated.

Keep existing installation running until you choose to upgrade. This release automatically migrates credentials. Back up your existing configuration securely and read SECURITY.md. For first use, verify each live service, browser behavior, and monitor-only status.

Governarr (previously Media Companion) is the local, no-subscription dashboard and optional worker governor for Tdarr Free. It does not replace Tdarr, Plex, Sonarr, Radarr or SABnzbd, and does not access media contents or modify media files. Version 0.3.0 added a separately controlled operations console, queue review, carefully scoped maintenance, capacity outlook, and the additional integrations below. The prior release replaced the Basic authentication popup with a dedicated sign-in and sign-out page and adds tabs, richer live metrics, history, CSV, events, Plex monitoring, optional remote node_exporter telemetry and Prometheus/Grafana integration.

## Stage 1 — Upgrade your running Governarr / Media Companion installation

This upgrade preserves API keys, login password, paths, policies and state/metrics.sqlite3. It rewrites .env to remove migrated credential and integration assignments, and removes legacy plaintext integration files after verifying the encrypted vault. The old history schema is kept intact; new metrics and events live in separate tables. No historic metrics are invented: additional fields start collecting only when configured.

1. Copy the ZIP to /mnt/user/appdata/ without overwriting your existing media-companion folder.
2. Open the Unraid terminal and run:

    cd /mnt/user/appdata
    unzip Governarr_Unraid_v1.0.1.zip
    bash /mnt/user/appdata/governarr-v1.0.1/upgrade.sh

   The script builds the 1.0.1 image while the prior container continues running, validates existing configuration, saves old source, then stops/replaces only the companion. It checks the new HTTP health endpoint and attempts to restore the previous container and configuration from the encrypted migration rollback if startup fails. It refuses to upgrade if control is already enabled.
3. Open **http://governarr.example.invalid:8788/** and enter your existing credentials in the new page. Sign-in sessions last 12 hours by default and expire whenever the companion process restarts. Check Overview, Integrations, Automation and Action Center; the new optional integrations initially show Not configured. Confirm Sonarr, Radarr, SABnzbd and Tdarr are connected, CPU readings and storage capacity still match the old dashboard, and mode remains Monitor only. Wait 40–60 seconds for rates.
4. Stop here for the guided rollout. Review the dashboard and Control tab diagnostics if needed. Do not expose .env, tokens, or password.

If startup fails:

    docker ps -a --filter name=governarr
    docker ps -a --filter name=media-companion
    docker logs --tail 60 governarr

Docker may leave PORTS blank in host networking. A WebUI metadata label is included, but an Unraid-native template is not; a CLI-installed container may lack some template-managed UI options.

The printed backup directory holds previous code, not credentials or the database. The existing image is retained. The new container is named governarr; the original appdata directory and existing metric names remain unchanged to avoid breaking historical data and dashboards. Existing numeric history is unchanged; new operations data is stored in state/operations.sqlite3. If interrupted during replacement, review docker ps -a before starting anything; do not run two companions simultaneously.

## Interactive dashboard and Action Center

- Overview → Customize dashboard opens an inline layout editor. Move cards/sections using the drag handles, rename or hide them directly, or use the editor to restore them, set columns, choose a preset and add widgets. Done editing returns to normal clickable cards. Display changes are browser-local and saved as you edit.
- Click overview metrics, app cards, counters, or charts to navigate to details. No dashboard click directly writes to another application.
- Action Center → Configure levels exposes severity and category filters inline. Fix eligible items opens a selection review (up to 30); individual actionable recommendations can open the existing confirmation dialog. The batch runs sequentially in the browser, respects cooldown, rechecks each action on the server, and stops on the first unsuccessful or unverified response. Keep the browser open. Review mode and existing per-service permissions remain unchanged.
- Maintenance checks only surface applicable blockers. Additional coverage limitations remain in collapsed diagnostics.

## Dashboard tabs

| Tab | Features |
|---|---|
| Overview | Current and recommended worker limits, reasons and blockers, CPU/network/cache/NAS cards, application summary and recent changes |
| Infrastructure | CPU, I/O wait, memory, network, cache and remote mount capacity, probe times, optional remote-host CPU, memory, disk and network |
| Applications | Tdarr node/workers, Arr queues/imports/commands/flagged records, health warnings/errors, wanted/missing and cutoff counts (optional details refresh every five minutes), SAB download and post-processing, optional aggregate Plex sessions |
| Action Center | Sonarr/Radarr/Lidarr queue doctor, stuck-item review, SAB notices, old history review, explicit action confirmations and audit |
| Discovery | Prowlarr indexer and health summary; Seerr request counts |
| Playback & Access | Tautulli activity; Wizarr summary; NeXroll API or reachability |
| Notifications | Apprise and Notifiarr reachability, optional explicit Apprise test request |
| History | 15-minute, one-hour, 6-hour, 24-hour or seven-day ranges; six metric groups; raw CSV export. Longer ranges are averaged into at most approximately 720 displayed buckets, not raw peaks. |
| Events | Recent worker recommendations, observed worker-limit and service-state transitions; severity filter |
| Integrations | Edit service addresses, masked credentials, exporter settings; test connections and save an encrypted credential vault |
| Preferences | Browser-local refresh interval, long-list collapse behavior, thresholds, page size and saved expansion choices |
| Automation | All four worker types, flexible weekly ceilings, immediate evaluation, thresholds and safeguards |
| Security | Vault, HTTPS status, insecure integrations, credential backup, rotation and security audit |

Disk capacity uses decimal GB below 1,000 GB and decimal TB at 1,000 GB or above. It is rounded for display; CSV and Prometheus retain numeric values in their documented units. Memory also uses decimal GB. High CPU alone is not a warning when batch encoding without competing resource-intensive workloads.

### Retention and privacy

The app stores seven days of aggregate numeric samples and event transitions; events returns the latest 300. API credentials, media titles, Plex users and filenames are not stored in numeric metrics. Local operations review may display media titles and store best-effort-redacted warning messages and action IDs; treat appdata as private. A new optional Plex token can grant more access than the app needs; protect it. Connection tests and the regular Plex, exporter, Sonarr, Radarr and SAB monitoring routines use read-only GET calls. The existing polling routines remain read-only. Scoped maintenance calls are separately gated; both Tdarr control and maintenance writes are disabled by default.

Login uses HttpOnly, SameSite=Strict sessions, CSRF tokens, a five-attempt/minute source-IP limit, logout and expiration. No Basic-auth challenge is sent. This is a LAN tool, not an internet-facing service. HTTP traffic including credentials and cookies is not encrypted; never port-forward it. For managed native HTTPS use the Security page and HTTPS.md. Alternatively deploy a trusted internal TLS reverse proxy that preserves the public Host and set SESSION_COOKIE_SECURE=yes only when visiting exclusively HTTPS. SESSION_HOURS is optional. Host networking allows host network visibility and is used intentionally for counters. NAS/cache volumes and root filesystem are read-only, capabilities dropped, user nonroot. The app never touches media files.

## Stage 2 — Configure integrations in the GUI (recommended)

Governarr v0.5.0 adds a protected **Integrations** tab. On your first visit it displays existing connection addresses and indicates whether API keys/tokens are already saved; it never returns the actual stored secret, including the Apprise saved notification URL. Use an actual base URL and API key from the relevant app; no keys need to be shared in chat.

1. Open **Integrations**, search for Lidarr, enter the actual URL and API key. Click **Test connection** to verify the draft with a read-only API call. If successful, click **Save**.
2. Repeat for Prowlarr, Seerr, Plex, Tautulli, Wizarr, NeXroll, Agregarr, Apprise and Notifiarr as desired. Remote host node_exporter connections are editable too. For Apprise delivery, save the endpoint, then use Notifications to explicitly test delivery.
3. Governarr persists integration settings and custom monitors inside **state/credentials.vault** (authenticated AES-256-GCM ciphertext, permissions 0600). The master key is stored in a separate private sibling directory. Secrets are never returned to the GUI.
4. Saved settings reload the polling connections automatically. A currently running telemetry/maintenance scan may briefly block a save; wait and retry. Blank masked credentials mean keep, unless you explicitly mark Clear. Changing a destination requires re-entering or clearing existing credentials. The app never tests the secret Apprise delivery URL directly: use the explicit notification action instead.
5. GUI edits are locked whenever Tdarr automatic control, enabled verified write scopes, or non-review maintenance are configured. In 0.9, revoke grants in Control access before changing integration destinations. For legacy bootstrap grants only, reset the bootstrap flags and recreate Governarr. Reverify affected services before restoring writes.

The original .env now holds non-secret bootstrap paths, policies and control authorization only. Do not re-add migrated API keys or login secrets. Use Integrations, Users & API, or the offline vault utility for recovery and metrics-token changes. See SECURITY.md.

**Preferences:** live pages refresh every 15 seconds by default, independently of server polling. Choose paused, 10s, 15s, 30s or 60s; configuration and preferences pages are not automatically reloaded. Long lists start collapsed at five entries by default; use the expand button or change the threshold, remembering choices, or queue page size in Preferences. Browser preferences are saved locally. **Automation:** overview of worker governor, failed Arr queue cleanup, SAB retention, warning rules, active safeguards, and simulator. Activation of live write scopes remains a deliberate bootstrap configuration step (see Stage 4).

## Stage 2A — Configure remote measurements

Open Integrations. Enter the Plex server address (default 32400), Plex token, and optional node_exporter metrics URLs (default 9100/metrics) for Plex and RackStation. Select the intended interface, mountpoint and disk device. Plex playback is informational and does not itself throttle Tdarr. Configure HTTPS on the source applications if supported.

Only non-secret policy and infrastructure settings remain in .env. If modifying those settings, stop the container and recreate with install.sh; do not add API keys to .env after migration.

## Stage 2B — Extended integration reference (review only)

Use the GUI for these integrations after migration. The environment names below identify the legacy/bootstrap setup fields for fresh installation only. Most keys can be found in the source app’s Settings. Do not put credentials in chat, screenshots or shell history.

| Service | Settings | Monitoring in this release |
|---|---|---|
| Lidarr | LIDARR_URL, LIDARR_API_KEY | Activity, queue progress and failed/warning/stall classification; scoped failed-queue removal eligibility |
| Prowlarr | PROWLARR_URL, PROWLARR_API_KEY | Indexer count and health; reported backoff if exposed by API |
| Tautulli | TAUTULLI_URL, TAUTULLI_API_KEY | Stream counts, direct play/stream, transcodes and aggregate bandwidth |
| Seerr | SEERR_URL, SEERR_API_KEY | Request counts, where available |
| Wizarr | WIZARR_URL, WIZARR_API_KEY | Status and aggregate counts where API returns them; no user identities or invitation codes |
| NeXroll | NEXROLL_URL, NEXROLL_API_KEY | Optional authenticated external status, preroll and schedule counts; fallback /health |
| Agregarr | AGREGARR_URL, AGREGARR_API_KEY | Optional authenticated collections count; fallback HTTP reachability |
| Apprise | APPRISE_URL | Exact URL reachability; optional notification test using APPRISE_NOTIFY_URL (saved configuration endpoint), APPRISE_USERNAME and APPRISE_PASSWORD |
| Notifiarr | NOTIFIARR_URL | Exact URL reachability; no write actions or notifications sent by this integration |

A reachability result is not proof of app or task health. Redirect/auth responses indicate an HTTP endpoint was reached, not an authenticated integration. Optional API fields/versions must be checked on your running instances. The app does not perform library edits, request approvals, invites, preroll changes, indexer changes, or collection edits. Do not configure any service URL to an action endpoint for availability checks. All optional integrations poll approximately every 180 seconds, independently of the 20-second resource/worker loop. Lidarr activity is not currently a direct Tdarr worker-policy trigger.

After entering the desired settings, use the review-mode reload commands above. Check the Discovery, Playback & Access, Notifications and Action Center tabs. All three Arr queues must be connected and completely scanned for cleanup proposals. The capacity outlook uses daily medians of seven-day history; a negative trend is projected only after at least four sampled calendar days; not a storage guarantee.

## Stage 2C — Action Center: review, then explicit writes

The two modes are independent: **CONTROL_MODE** governs Tdarr; **MAINTENANCE_MODE** governs cleanup. Keep Tdarr in monitor mode while testing. In review mode the proposal buttons are disabled. No actions are sent automatically. A configured Apprise notification test is an explicit outbound action independent of cleanup.

- **Queue doctor:** possible stall = no observed progress for six hours (not proof of failure). Import pending/blocked, intentional pauses, active downloads, uncertain states and warnings require human review. Only a matching terminal SAB failure with an unchanged Arr record for at least 30 minutes, exact ID match, inactive SAB queue and complete required queue scans can become a removal candidate. Manual removal removes the Arr queue record only, requests no client deletion, no blocklist, no redownload and no category change. Verify the installed Arr API (Sonarr/Radarr v3, Lidarr v1) before enabling.
- **SAB completed history:** by default older than three days and no current Arr/SAB queue references, with exact positive Arr history import evidence. Archive rather than permanently delete; preserve download files. Failed entries, incomplete scans, unknown queue IDs, or entries without matching import evidence are never eligible. Manual external imports or missing history may keep otherwise legitimate old entries visible.
- **SAB warnings:** current list can be explicitly cleared with redacted copies retained locally; manual view may include errors. Automatic clearance, if individually enabled, requires every captured notice to be a warning at least 24 hours old. A new notice can arrive between the fresh check and SAB's clear-all operation; keep automatic warning clearing off if that matters.
- **Audit:** actions are freshly revalidated, attempted once per candidate fingerprint, confirmed via readback, and logged. Ambiguous responses are not blindly retried. The local warning archive retains records for up to 30 days, audit up to 90 days; no title or user labels are exported to Prometheus. Human review is still necessary if upstream APIs change.
- **Scope:** bounded scans (up to 1,000 items per queue/history; three latest Arr history pages per configured service; 500 warnings). Incomplete queue coverage blocks changes. A small queue review may take 30+ minutes to accumulate evidence. Operations do not require Docker socket access or media file writes.

In 0.9, use **Control access** instead of editing bootstrap flags. Authorize the specific manual maintenance scope, then open Action Center, read the proposal, confirm one eligible operation, and verify original application and audit. For SAB only, a successful verified manual operation unlocks the option to authorize automatic operation of the same scope. Return to read-only via Revoke all. See CONTROL_ACCESS.md.

API references: https://sabnzbd.org/wiki/advanced/api ; https://sonarr.tv/docs/api/ ; https://radarr.video/docs/api/ ; https://lidarr.audio/docs/api/ ; https://github.com/Tautulli/Tautulli/wiki/Tautulli-API-Reference ; https://docs.prowlarr.com/ ; https://docs.seerr.dev/ . These are starting points; verify your installed versions.

## Stage 3 — Optional Prometheus and Grafana (recommended for longer retention)

- **Governarr:** custom worker policy, live overview, event history and integration metrics.
- **Prometheus:** scrapes metrics from Governarr and other exporters, stores long-term time series and evaluates alerts.
- **Grafana:** reads Prometheus and provides detailed comparison dashboards and alert visualization.

No subscription is necessary for self-hosted Prometheus/Grafana OSS. Extra containers aren't required for the companion itself. Install or reuse them separately when ready. This upgrade does not deploy or change either service.

1. Generate a private random scrape token at least 24 characters long (for example, run openssl rand -hex 32 locally). Set it with the offline vault utility (set-prometheus-token) and restart Governarr. See SECURITY.md. Do not reuse the UI password.
2. Use integrations/prometheus-scrape.yml.example to merge the job into your Prometheus YAML. Mount a private file at /etc/prometheus/media-companion.token containing only that token; restrict access to the Prometheus process. The app's /metrics endpoint returns 404 when disabled and 401 without the correct bearer token. Stale numeric telemetry is omitted.
3. Add integrations/media-companion-alerts.yml if desired. Review thresholds to match your actual policy. Configure Alertmanager or Grafana separately for notifications (this file alone does not notify).
4. In Grafana add your Prometheus instance as a data source. Dashboards → New → Import, select integrations/grafana-media-companion.json and select the Prometheus source. Its 17 panels cover workers, storage, CPU/I/O, network, Plex, queues and service availability. Optional panels remain empty until corresponding metrics exist. The JSON is structurally validated but has not been installed in a live Grafana instance.
5. Confirm the scrape target and dashboard populate, then choose retention based on available storage. Prometheus/Grafana can also scrape node_exporter and Synology SNMP exporter directly for richer host/physical disk telemetry. Companion's own retention is limited to seven days.

## Stage 4 — Worker automation

Connect Tdarr, open **Control access**, verify a real single-worker decrease and readback for the selected node, then choose Manual control or Automatic control. Enable automatic increases if you want the schedule to raise worker limits overnight. Save the schedule and use Apply saved schedule now. Read-only sends no worker commands. See CONTROL_ACCESS.md for the exact steps, blockers, per-type GPU/health worker verification, and advanced fleet limitations.

## Fresh install (only if there is no existing installation)

Extract this folder to /mnt/user/appdata/media-companion (rename versioned folder if needed), copy .env.example to .env, configure existing service URLs and credentials, confirm NAS mount and cache folder, then run bash install.sh. The image builds locally from Python 3.12 slim; its floating tag can change. Verify host port 8788 is available. Installer requires the NAS path to be an actual mountpoint before starting.

## Verification

108 Python tests passed (including authenticated HTTP, verified local TLS sockets, automatic trial rollback, certificate recovery, simulated third-party write/readback, scoped keys, roles, recovery, Plex PIN flow, agent isolation and allowlists, encrypted backup recovery, OIDC signatures and TOTP replay protection). JavaScript syntax and formatting/dialog tests plus shell syntax passed. A rendered browser was unavailable in this environment; card spacing and live Unraid/Docker, SMTP, Plex and community API compatibility are not verified. Use your existing test library and enable writes only after actual verification.

## 0.8.0 automation upgrade

See AUTOMATION.md for the visual rule builder, profiles, temporary overrides, fleet planning and control, routing, timeline, simulation and emergency pause. The new policy and routing are disabled by default. Click the mode badges to open readiness diagnostics. Dashboard design and recommendation-level settings are now inline only.

Verification for 0.8.0: 85 Python tests (including authenticated HTTP and mock Tdarr contracts), JavaScript syntax and existing UI tests, unique HTML ID checks, and shell syntax checks passed. The headless browser launch failed because Chromium's binary is absent; rendered card spacing is not visually verified. No live Unraid service or Docker deployment was tested.
