# Governarr 0.8.0 — Automation Studio

## Existing installation

Upgrade in monitor/review mode using the included upgrade script. Keep TDARR_CONTROL_VERIFIED, ALLOW_AUTO_INCREASE, the three additional worker flags and TDARR_FLEET_CONTROL_VERIFIED set to no. The existing state, credentials vault and schedule remain in appdata. New automation settings and history are stored separately in state/automation.json and automation.sqlite3 (private permissions). New rules, fleet allocation and automatic notification routing are off by default.

## Why a saved or forced schedule may not change Tdarr

- **Tdarr monitor**: zero worker commands. **Maintenance review**: recommendations only for queue/history cleanup. These are independent permissions.
- Force apply queues a new evaluation even if telemetry is currently running. It does not bypass the worker API contract, a manual pause, manual zero, manual-change latch, ambiguous-write fault, resource ceilings, confirmation count, or cooldown. The Summary and schedule cards show the actual target and controller state; do not confuse a completed evaluation with a verified change.
- Inspect your actual installed Tdarr API docs and test a single worker step on a non-production node at a natural checkpoint, confirming readback and pause fields. Confirm the configured API port (often 8266, not the 8265 UI port), exact node name and API key. Disable any competing Tdarr scheduler before enabling Governarr. Only after successful verification use CONTROL_MODE=auto and TDARR_CONTROL_VERIFIED=yes and recreate the container via the documented install procedure. ALLOW_AUTO_INCREASE=yes is additionally necessary for increases such as 2 → 4. Extra GPU/health types require independent verification flags. An existing manual-change/fault latch requires investigation before a deliberate restart; do not reset it just to force a write.
- Governarr cannot verify the installed contract from this development environment. Keep the flags off until you verify locally. See README for removal/recreation and backup instructions.

## Studio

Summary shows current permissions, targets, blockers, profile, temporary override and schedule conflict report. Rules support up to 24 rules, 4 OR groups, 6 AND conditions per group. Conditions use only allowlisted observed fields and connection states. Rules may cap workers, suspend automatic maintenance, and request routed notifications. No custom scripts, shell commands, generic external writes, file deletion, active download removal or autonomous Arr failure removals are permitted. Rules are deliberately constrained to verified existing actions.

Profiles (Existing schedule, Maximum Throughput, Balanced, Quiet Hours, Maintenance) are editable and custom profiles can be added. Active profile and matched rule caps reduce schedule targets; temporary overrides replace selected schedule/profile values for 5 minutes to 7 days, still subject to core resource ceiling and matched/unknown policy rule caps. Profiles are not unconditional worker counts. Unmanaged extra worker types remain unchanged unless explicitly configured. Unknown rule evidence conservatively restricts the cap or holds automatic maintenance, and cannot trigger a notification.

Fleet allocation covers exact ID/name, explicit worker types, per-type caps and relative weight for nodes on the configured Tdarr server. Per-type aggregate budgets only cover explicitly managed node/type pairs, not unmanaged nodes or other servers. Fleet writes require TDARR_FLEET_VIEW=yes, TDARR_FLEET_CONTROL_VERIFIED=yes, verified CPU contract, auto mode, explicit per-node/type verified selections, and independent GPU/health scopes. The UI can plan without those permissions. A missing, paused or ambiguous managed node prevents fleet writes. Reductions precede increases. Manual limits and fault latches are retained within the process. Hardware capability is declared by the administrator, not discovered or independently certified by Governarr.

Failure settings retry read-only preflight/readback, never a mutation. Shared cooldown cannot be lower than bootstrap. Consecutive unavailable evaluations can suspend all outbound actions if enabled; a single ambiguous mutation still latches its controller. Emergency pause blocks new Tdarr, maintenance and notification requests, persists on disk and leaves monitoring running. In-flight actions may complete. Resume preserves individual controller latches.

Notifications support existing Discord, Slack, Pushbullet, Pushover, Telegram, ntfy and Apprise credentials. Routing is disabled initially; explicitly enable and create routes per event, severity and destination. No historical replay on activation. Delivery claims prevent duplicate retry after ambiguous outcomes. Cooldowns are per route/provider. Provider acceptance is not proof of device delivery. The app does not include media titles, secrets or account details in automated notification payloads.

Timeline lists up to 100 recent automation events and upcoming estimated schedule boundaries, evaluation and override expiry. It is not a guarantee of execution time. Export displayed records. The simulation uses up to 720 sampled observations from up to seven days of telemetry collected starting in 0.8.0; there is no fabricated older data. The result estimates caps/unknown conditions and possible overlaps, not job completion times or actions actually taken. Simulation does not send writes. The original external read-only API remains read-only; aggregate studio status is included with automation data.

## UI

Dashboard designer lives only on Overview. Recommendation-level controls live in Action Center. The Tdarr and maintenance mode badges open Automation Summary. General appearance, browser-local list/collapse defaults, navigation labels (within dashboard designer), and preference backup remain available; page-specific controls are kept near the related page.
