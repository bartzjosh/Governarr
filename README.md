<p align="center">
  <img src="static/governarr-icon.png" alt="Governarr logo" width="100" />
</p>

<h1 align="center">Governarr</h1>
<p align="center"><strong>One workspace for self-hosted media infrastructure, observability and verified automation.</strong></p>
<p align="center">
  <a href="https://github.com/bartzjosh/Governarr/releases"><img alt="Releases" src="https://img.shields.io/github/v/release/bartzjosh/Governarr?include_prereleases&label=release"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <a href="https://github.com/bartzjosh/Governarr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bartzjosh/Governarr/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776AB">
  <img alt="Unraid and Docker" src="https://img.shields.io/badge/platform-Unraid%20%7C%20Docker-F15A2B">
</p>

## What is Governarr?

Governarr brings your media services and their underlying infrastructure into
a single local dashboard. See what is happening across Tdarr, Sonarr, Radarr,
SABnzbd, Plex, NAS storage and optional integrations, then make informed
decisions about worker capacity, queue maintenance and infrastructure health.
It runs independently of those applications and complements, rather than replaces, them.

**Safety first:** the default is monitor-only. Optional writes require explicit,
verified, narrowly scoped permission and are separated from ordinary monitoring.
Governarr does not access media contents, unlock paid features, or require a
cloud subscription. Live third-party API compatibility needs verification on
your own installation.

## Highlights

| Feature | What it does |
| --- | --- |
| Live overview | Worker policy, CPU, I/O, network, NAS and transcode cache, app activity and recent events |
| Scheduling | Weekly ceilings, independent worker types, time zones, overnight rules and preview |
| Action center | Review queue diagnostics, service health and suggested maintenance before acting |
| Operations workspace | Infrastructure catalog, optional Linux agents, bounded Docker visibility, reports, policy revisions and encrypted backup/recovery |
| Integrations | Tdarr, Sonarr, Radarr, SABnzbd, Plex, Prowlarr, Lidarr, Seerr, Tautulli, Wizarr, NeXroll, Agregarr, and optional community connectors |
| Observability | Local history, CSV export, Prometheus/Grafana, optional exporters and declarative dashboard widgets |
| Personalization | Themes, customizable dashboards, local roles and per-user layouts |
| Security | Authenticated encrypted credential vault, scoped permissions, optional HTTPS, local roles, TOTP/OIDC and read-only external API |

## Screenshots

A look at Governarr in a responsive browser layout. These images were captured
from the deployed v1.0.0 interface, which illustrates the core workflows available
in the v1.0.1 public release. The aggregate metrics shown are sample readings
from the deployment, not a benchmark. Screens were reviewed and framed to exclude
private endpoints, credentials, account identities, media titles, and internal
node names.

| Dashboard overview | Application monitoring |
| --- | --- |
| [![Dashboard overview](docs/screenshots/overview.jpg)](docs/screenshots/overview.jpg) | [![Application monitoring cards](docs/screenshots/applications.jpg)](docs/screenshots/applications.jpg) |
| Monitor worker recommendations, resource headroom, and workload activity. | Track queue health, application activity, and playback status. |

| Worker scheduling | Action center |
| --- | --- |
| [![Weekly Tdarr worker schedule](docs/screenshots/worker-scheduling.jpg)](docs/screenshots/worker-scheduling.jpg) | [![Action center with read-only recommendations](docs/screenshots/action-center.jpg)](docs/screenshots/action-center.jpg) |
| Preview weekly capacity windows and independently configure worker ceilings. | Review recommendations and scoped maintenance proposals before approving changes. |

### Secure sign-in

![Governarr secure sign-in screen](docs/screenshots/login.jpg)

For contributors creating new screenshots, the [local documentation fixture](docs/demo_server.py)
provides synthetic telemetry without connecting to real services. Browse the
[original screenshot files](docs/screenshots/).

## Quick start — Unraid

### Requirements

- An Unraid host with Docker enabled; terminal access is needed for first installation.
- A real, mounted Unraid remote NAS path (under `/mnt/remotes/`) and an existing
  transcode-cache path (under `/mnt/`).
- Optional service URLs and API credentials from integrations that you want to monitor.
- A unique owner password, at least 12 characters. Keep it private.

The provided installer targets Unraid. Other Docker/Linux environments may
require deployment adaptations; generic Compose support is not claimed.

1. Download the latest **Governarr_Unraid_v*.zip** from [Releases](https://github.com/bartzjosh/Governarr/releases).
2. Copy the ZIP to a private location on your Unraid server (for example,
   `/mnt/user/appdata/`), unpack it and enter the extracted directory.
3. Create the local bootstrap configuration:

```bash
cd /mnt/user/appdata
unzip Governarr_Unraid_v1.0.1.zip
cd governarr-v1.0.1
cp .env.example .env
chmod 600 .env
# Edit .env locally with your own password, mount paths and bind address.
nano .env
```

4. Set the following fields for your environment. Do not copy another user's paths or addresses.

| Field | Setup |
| --- | --- |
| `UI_PASSWORD` | Unique owner password; do not publish the file |
| `NAS_HOST_PATH` | The actual mounted remote share; fill in the blank configuration field locally |
| `CACHE_HOST_PATH` | An existing transcode-cache directory |
| `SMB_SHARE_MATCH` | Your share's matching identifier, if used |
| `BIND_IP` | Loopback initially, or the trusted local Unraid LAN address |
| `TDARR_URL`, `TDARR_NODE_NAME` | Optional service base URL and exact worker target |
| `CONTROL_MODE` | Keep `monitor` until verification and deliberate authorization |

5. Run the installer and review its validation:

```bash
bash install.sh
```

   Open the LAN-only address printed by the installer. If you retained loopback,
   use an appropriately configured local access path. For remote LAN access,
   set the host's own trusted LAN address before installation. Never forward the
   application port directly to the Internet.

6. Sign in, check Monitor only, and use **Integrations** to configure services.
   Review [SECURITY.md](SECURITY.md) and [HTTPS.md](HTTPS.md) before enabling
   alternate access or write control.

### Upgrade an existing installation

Make a verified private backup of configuration, vault key and state; turn off
all write control. Unpack the release into a new directory alongside your existing
installation and run the new version's `upgrade.sh` from that directory.
It performs migration and includes startup checks and rollback handling.
Do not overwrite a running installation or extract over its state.
Read the [complete installation and upgrade guide](INSTALLATION.md).

## How it works

```mermaid
flowchart LR
  A[Browser UI] --> B[Governarr]
  B --> C[Local telemetry and history]
  B --> D[Encrypted credential vault]
  B --> E[Configured app APIs]
  B --> F[Policy and scheduler]
  F -->|Explicit verification and permission only| E
```

The Python server and plain-JavaScript UI run in one container. Optional Linux
agents and Prometheus/Grafana are separate components—not required for the core
application. For module responsibilities and safety invariants, see the
[architecture guide](docs/ARCHITECTURE.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation / upgrade](INSTALLATION.md) | Detailed setup, configuration, existing installations and verification |
| [Security](SECURITY.md) / [HTTPS](HTTPS.md) | Vault, migration, backups, TLS and incident reporting |
| [Control access](CONTROL_ACCESS.md) | Permission scopes and verification |
| [Automation](AUTOMATION.md) | Worker policies, schedules and guarded rules |
| [Identity](IDENTITY.md) | Roles, authentication, API tokens and owner recovery |
| [API](API.md) | Versioned read-only API and access boundaries |
| [Infrastructure](INFRASTRUCTURE.md) / [Platform](PLATFORM.md) | Studio, agents, reports, recovery and operations |
| [Community integrations](COMMUNITY.md) | Integration catalog and supported monitoring capabilities |
| [Contributing](CONTRIBUTING.md) | Local development and testing |

## Releases

Use the [GitHub Releases page](https://github.com/bartzjosh/Governarr/releases)
for versioned installation archives, checksums and release notes. The
[changelog](CHANGELOG.md) records release history, including earlier development
milestones. The repository's CI runs backend/frontend regression checks and a
credential hygiene audit. A release workflow builds the distributable ZIP and
matching SHA-256 checksum from a version tag, only after validation succeeds.
No production environment, private key or integration token is required in GitHub.

## Project status and limitations

Governarr is independently maintained software. Use monitor mode first and
validate integrations and permissions on your own versions before enabling
writes. Historical/remote metrics are sampled and may be incomplete. This
project is not affiliated with or endorsed by Unraid, Tdarr, Plex, or other
integration providers. Names identify compatible integrations only.

## Contributing and support

Report reproducible bugs or propose improvements via [Issues](https://github.com/bartzjosh/Governarr/issues).
Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Please
never include unredacted production configuration, credential values, private
network addresses, user/media identities, or logs containing secrets in a report.

For security vulnerabilities, follow the private reporting procedure in
[SECURITY.md](SECURITY.md).

## License

Governarr is distributed under the [MIT License](LICENSE).
