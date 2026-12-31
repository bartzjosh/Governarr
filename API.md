# Governarr v0.8.0 — External JSON API v1

Disabled by default. After installation, open **Security → External read-only API** through your trusted HTTPS dashboard. Generate a token, copy it to your password manager or application secret store, reauthenticate, and save. Generating a new token revokes the previous token. If you still use plain LAN HTTP, use the offline `vaultctl set-api-token` procedure in SECURITY.md; the API will accept authorized LAN requests but HTTP does not encrypt the bearer credential. Configure HTTPS before sending sensitive credentials over the network.

Send one of these request headers (the displayed values are placeholders, not credentials):

- `Authorization: Bearer YOUR_API_TOKEN`
- `X-API-Key: YOUR_API_TOKEN`

No query-string authentication. Do not share the token with untrusted scripts or services. The API is separate from the dashboard session and the Prometheus /metrics token. It cannot access internal settings, integration keys, administrative write endpoints or individual job/media/user records. Maximum 120 authenticated requests per rolling minute. Prefer polling every 30–60 seconds or longer. The external API never starts a new telemetry poll: it serves collected data.

| Method | Route | Response |
|---|---|---|
| GET | /api/v1/status | Full aggregate overview: telemetry, services, automation and maintenance totals |
| GET | /api/v1/telemetry | Unraid CPU, memory, network, storage and RackStation mount/capacity |
| GET | /api/v1/services | Allowlisted numeric application/service activity and connection status |
| GET | /api/v1/automation | Worker limits/recommendations for four worker types, schedule timezone, current evaluation and maintenance summary |
| GET | /api/v1/history?range=1h | Numeric time series, downsampled to at most 720 rows |

History ranges: 15m, 1h, 6h, 24h, 7d. UTC Unix seconds for timestamps. GB is decimal, Mbps is megabits/sec. Missing fields/values are unavailable, not zero. Snapshot and service objects carry freshness flags. A recommendation for an older saved schedule is reported not fresh, with a null target. Cached data might be stale; always inspect freshness. Operations scans and telemetry polls run independently.

Example terminal workflow (use your own trusted HTTPS hostname; the prompt does not put the credential in shell history):

```bash
read -rsp 'Governarr API token: ' GOVERNARR_TOKEN; echo
printf 'header = "Authorization: Bearer %s"\n' "$GOVERNARR_TOKEN" | \
  curl --fail --silent --show-error --config - \
  https://governarr.example.internal/api/v1/status
unset GOVERNARR_TOKEN
```

HTTP status codes: 200 success (may contain stale or unavailable samples), 400 bad range/query, 401 missing or invalid token, 404 API disabled or unknown resource, 405 POST not allowed, 429 rate limit. No write endpoints are exposed under /api/v1/. Other HTTP methods are not implemented. Native browser permissions remain independent. Home Assistant REST sensors, Grafana JSON-capable data sources and scripts can use these endpoints with appropriate secret storage; existing Prometheus scrape support remains separate. No external client is installed or configured automatically.

Version 0.8.0: the existing automation response additionally includes aggregate studio status (paused, suspended, rule_engine, matched, override_expires). The separate session-authenticated UI automation routes are not part of the external API and require CSRF for writes.

## v0.9 scoped access

Use **Users & API → API keys** over HTTPS. Permission presets are convenience selections; actual enforcement is per route. Each key has an independent scope list, expiration (7/30/90/365 days), and revocation. Tokens are displayed once and stored only as hashes inside the encrypted vault. Use separate keys for each consumer. Existing Security legacy token grants all read scopes and remains supported; it is independent of scoped keys. The Prometheus token remains separate.

| Scope | Endpoint | Contents |
|---|---|---|
| telemetry | GET /api/v1/telemetry | Host, network and storage data |
| services | GET /api/v1/services | Core application aggregates |
| automation | GET /api/v1/automation | Worker/schedule and maintenance aggregates |
| history | GET /api/v1/history?range=1h | Historical metric rows |
| infrastructure | GET /api/v1/infrastructure | Community infrastructure telemetry, sample timestamp, open incident count |
| status | GET /api/v1/status | Combined core telemetry, services and automation; wider than individual scopes |

A missing/wrong/expired/out-of-scope key is denied. API keys cannot access browser-only endpoints, write to third-party services, edit configuration, or log in. Use a scoped Operator or Administrator browser session and separately authorized Control access for supported writes.

When the existing Prometheus export is enabled, fresh community observations also expose governarr_community_probe_healthy, governarr_community_probe_latency_ms and governarr_community_numeric with bounded service/field labels. Community APIs are read-only and endpoint-only probes indicate reachability rather than service readiness.
