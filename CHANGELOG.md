# Changelog

Notable changes are recorded here. Versions use [Semantic Versioning](https://semver.org/).
The first public release is based on the existing 1.0.1 distribution; earlier
entries describe the project's documented development milestones, not published Git tags.

## [1.0.1] — First public release

### Added
- Staged control permission changes, with a single owner-password confirmation and atomic server-side validation.
- Public installation, contribution, architecture, and security guidance.
- Repository hygiene rules, public-release audit, continuous integration, and repeatable release packaging.

### Changed
- Replaced installation-specific addresses, node names, storage examples and personal labels with generic examples.
- Set the sample's initial web bind address to loopback and left optional integration endpoints unconfigured.
- Preserved the existing monitor-only defaults and verified-control protections.

## 1.0.0 — Operations workspace

- Optional outbound Linux agents; scoped restart controls; read-only network telemetry.
- Encrypted backup and isolated restoration, policy checkpoints, release tracking, reports, media analytics, extension widgets, per-user layouts, status and audit views.
- Optional TOTP and OIDC sign-in, local owner recovery, and installable mobile web app without offline authenticated content.

## 0.9.1 — Managed HTTPS

- Owner-controlled HTTPS with certificate preparation, a timed confirmation and rollback, renewal and offline recovery.
- Transport-aware health checks, no Docker socket mount for managed TLS.

## 0.9.0 — Control and observability

- Read-only/manual/automatic control scopes, verified worker types and scoped maintenance.
- Local roles, scoped expiring API keys, optional Plex sign-in and email recovery.
- Community integration catalog and infrastructure studio with topology, incidents, analytics and local-model advisory.

## 0.8.0 — Interaction and scheduling

- Accessible themed dialogs, asynchronous schedule evaluation, recommendation snoozing and read-only versioned API.

## 0.7.x — Scheduling

- Weekly worker ceilings, priority, overnight windows, timezone and preview; rule import/export and safeguards.
- Themes and address normalization; additional read-only service probes.

## 0.6.0 — Credential protection

- Authenticated encrypted vault, key separation, credential migration, encrypted backups, rotation and transport safeguards.

## 0.5.0 — Dashboard and operations

- Dashboard layout and themes, event and metrics export, history, additional service monitors and notification tests.

## 0.4.0 and earlier

- Foundations: local media and infrastructure monitoring, policy recommendations and worker governance.

See [INSTALLATION.md](INSTALLATION.md) for detailed historical upgrade notes.
