# Infrastructure studio
- Health: sampled service availability, probe latency, reported versions and metric data. The scan runs every 120 seconds after completing the previous pass. Availability is the percentage of recorded samples that were healthy, not a promise of continuous uptime. P95 is based on available observations in the selected date range; latency baselines need at least twenty samples.
- Topology: edit directed dependencies. No cycles. The supplied topology reflects the existing Unraid/RackStation and separate Plex host; edit it for your own infrastructure.
- Incidents: correlation of failed observations through the dependency map, not definitive root cause. Snooze incident visibility or designate a maintenance window, neither grants/pauses remote mutations. Latest incident per source retained, not full incident recurrence history.
- Performance, storage, downloads: known aggregate observations for configured services. Missing values are not zero. Capacity data pulled from existing telemetry; no disk SMART remediation or container restart.
- Media quality: explicit read-only scan of at most 1,000 Plex movie/episode metadata records with aggregate codec, resolution, audio and reported HDR information; does not decode media, modify files or prove visual quality.
- Reports: available history export and current aggregate CSV. Version drift compares observed versions against your explicitly configured expectations, not automatic vendor release checks.
- Backup & audit: non-secret automation/schedule/topology export; use Security for encrypted portable vault backup. 
- Local AI: optional configured Ollama server/model; sends aggregate sanitized telemetry plus your question to that server. Advisory responses only; no automatic command execution, no AI-generated changes to external services.
- API explorer: preview aggregate infrastructure output. Scoped token required for external access.

Community service state, latency and optional numeric custom field are available as automation rule conditions when observations are fresh. These conditions may only act through the existing allowlisted policies and separate control grants. Unknown/stale inputs do not qualify as positive matches.
