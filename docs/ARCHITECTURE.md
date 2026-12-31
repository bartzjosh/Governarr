# Architecture

Governarr is a self-hosted Python application with a browser UI. It reads local
host telemetry plus explicitly configured application APIs; it stores history
and operational state locally. It does not need direct access to media contents.

```mermaid
flowchart LR
  B[Browser] -->|Authenticated HTTP or HTTPS| G[Governarr HTTP service]
  G --> P[Policy and schedule evaluation]
  G --> V[Encrypted credential vault]
  G --> S[(Local state and history)]
  G --> I[Read-only integration adapters]
  I --> T[Tdarr and media services]
  I --> H[Linux / NAS / exporter telemetry]
  P -->|Verified and explicitly permitted actions only| W[Scoped actuator]
  W --> T
```

## Main components

| Component | Responsibility |
| --- | --- |
| `companion.py` | HTTP server, application orchestration, telemetry, policies and API routing |
| `settings.py`, `community.py`, `custom.py` | Integration catalog, validated settings, explicitly configured probes |
| `operations.py` | Queue observation, maintenance suggestions and separately authorized actions |
| `worker_schedule.py`, `automation.py` | Schedule ceilings, rule evaluation, action allowlists and interlocks |
| `control_access.py` | Durable, scoped write permissions and explicit verification |
| `vault.py`, `vaultctl.py` | Authenticated credential storage, migration, rotation and offline recovery tools |
| `identity.py`, `federated.py`, `managed_tls.py` | Local roles, optional identity providers and transport security |
| `hub.py`, `platform_ops.py`, `network_ops.py` | Catalog, operational state, agents, encrypted backups, reports and network monitoring |
| `external_api.py` | Versioned aggregate read-only API |
| `static/` | Dependency-light browser UI and client-side layout/preferences |
| `agent/` | Optional Linux agent, separately deployed and enrolled |
| `tests/` | Backend and frontend regression tests |

## Security invariants

- Monitor-only/review behavior is the starting point. A read result does not
  prove a remote write contract.
- Write operations require local verification and applicable permissions;
  policy ceilings do not guarantee that a worker will be started.
- Integration credentials, private vault keys and runtime state must remain
  outside source control. Use a private backup and verify restoration.
- The host never needs to publish the app directly to the Internet.
- External APIs and remote-agent data must be bounded and treated as untrusted.
- The UI distinguishes stale or unavailable telemetry from real healthy data.

See [SECURITY.md](../SECURITY.md), [CONTROL_ACCESS.md](../CONTROL_ACCESS.md),
[AUTOMATION.md](../AUTOMATION.md) and [PLATFORM.md](../PLATFORM.md) for the
implementation details and operational constraints.
