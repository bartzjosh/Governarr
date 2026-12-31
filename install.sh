#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ -f .env ]] || { echo "Copy .env.example to .env and edit it locally first."; exit 1; }
getvar(){ grep -m1 -E "^$1=" .env | cut -d= -f2- || true; }
NAS="$(getvar NAS_HOST_PATH)"
CACHE="$(getvar CACHE_HOST_PATH)"
BIND="$(getvar BIND_IP)"
PORT="$(getvar UI_PORT)"
MODE="$(getvar CONTROL_MODE)"
for scope in TDARR_TRANSCODEGPU_VERIFIED TDARR_HEALTHCHECKCPU_VERIFIED TDARR_HEALTHCHECKGPU_VERIFIED TDARR_FLEET_CONTROL_VERIFIED; do
  if [[ "$(getvar "$scope")" == yes && "$MODE" != auto ]]; then echo "Additional worker write scopes require verified automatic control."; exit 1; fi
done
IMAGE=local/governarr:1.0.1
[[ -n "$NAS" && -n "$CACHE" && -n "$BIND" && "$PORT" == "8788" ]] || { echo "Missing path/IP or UI_PORT must be 8788."; exit 1; }
[[ "$NAS" == /mnt/remotes/* && "$CACHE" == /mnt/* ]] || { echo "Unexpected host path; check .env."; exit 1; }
[[ -d "$NAS" && -d "$CACHE" ]] || { echo "Storage path does not exist; no folders were created."; exit 1; }
mountpoint -q -- "$NAS" || { echo "RackStation path is not an actual mountpoint; stop and verify using findmnt."; exit 1; }
has_flag(){ local name="$1"; shift; local arg; for arg in "$@"; do [[ "$arg" == "$name" ]] && return 0; done; return 1; }
MAINTENANCE="$(getvar MAINTENANCE_MODE)"
if [[ -n "$MAINTENANCE" && "$MAINTENANCE" != review ]]; then
  [[ "$MAINTENANCE" == manual || "$MAINTENANCE" == auto ]] && has_flag --enable-verified-maintenance "$@" || { echo "Maintenance writes require explicit verification and --enable-verified-maintenance."; exit 1; }
fi
if [[ "$MODE" == auto ]]; then
  has_flag --enable-verified-control "$@" && [[ "$(getvar TDARR_CONTROL_VERIFIED)" == yes ]] || { echo "Automatic setup requires explicit API verification."; exit 1; }
elif [[ "$MODE" != monitor ]]; then
  echo "CONTROL_MODE must be monitor or auto."; exit 1
fi
if docker container inspect governarr >/dev/null 2>&1 || docker container inspect media-companion >/dev/null 2>&1; then echo "A Governarr or legacy Media Companion container already exists; no change made."; exit 1; fi
chmod 600 .env
mkdir -p state
chown 99:100 state
chmod 750 state
KEY_DIR="$(pwd)-vault-key"
[[ ! -L "$KEY_DIR" && ! -L state ]] || { echo "State/key directory cannot be a symlink."; exit 1; }
mkdir -p "$KEY_DIR"; chown 99:100 "$KEY_DIR"; chmod 700 "$KEY_DIR"
if [[ "${MC_USE_LOCAL_IMAGE:-}" != yes ]]; then
  docker build -t "$IMAGE" .
else
  docker image inspect "$IMAGE" >/dev/null
fi
vaultctl(){ docker run --rm --network none --user 0:0 --entrypoint python   --mount "type=bind,source=$(pwd),target=/config"   --mount "type=bind,source=$KEY_DIR,target=/vault-key"   "$IMAGE" /app/vaultctl.py --state /config/state --env /config/.env --key-dir /vault-key "$@"; }
TLS_MODE="$(getvar UI_TLS_MODE)"
if [[ -z "$TLS_MODE" ]]; then
  if [[ "$(getvar SESSION_COOKIE_SECURE)" == yes ]]; then TLS_MODE=proxy; else TLS_MODE=off; fi
fi
[[ "$TLS_MODE" == off || "$TLS_MODE" == proxy || "$TLS_MODE" == native ]] || { echo "Invalid UI_TLS_MODE."; exit 1; }
tls_args=()
if [[ "$TLS_MODE" == native ]]; then
  CERT="$(getvar TLS_CERT_HOST_PATH)"; KEY="$(getvar TLS_KEY_HOST_PATH)"
  [[ -n "$CERT" && -n "$KEY" && -f "$CERT" && -f "$KEY" ]] || { echo "Native TLS needs a readable certificate and private key."; exit 1; }
  tls_args=(--mount "type=bind,source=$CERT,target=/tls/tls.crt,readonly" --mount "type=bind,source=$KEY,target=/tls/tls.key,readonly")
fi
# The original files are encrypted and then removed, including .env credential assignments.
# A pending rollback is encrypted inside the vault until health verification completes.
vaultctl migrate
vaultctl verify
# Managed TLS is stored in state; explicit host TLS/proxy still takes precedence.
WEB_SCHEME=http
if [[ "$TLS_MODE" == off && -f state/managed-https.json ]] && grep -Eq '"active"[[:space:]]*:[[:space:]]*"[0-9a-f]{24}"' state/managed-https.json; then WEB_SCHEME=https; fi
# Explicit native mode always uses HTTPS even without managed state.
[[ "$TLS_MODE" != native ]] || WEB_SCHEME=https
args=(--detach --name governarr --restart unless-stopped --network host
  --label "net.unraid.docker.webui=${WEB_SCHEME}://${BIND}:${PORT}/"
  --env-file .env --env VAULT_KEY_DIR=/vault-key --env STATE_DIR=/state --env "UI_TLS_MODE=$TLS_MODE" --env TLS_CERT_PATH=/tls/tls.crt --env TLS_KEY_PATH=/tls/tls.key --user 99:100 --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --cap-drop ALL --security-opt no-new-privileges
  --mount "type=bind,source=$(pwd)/state,target=/state"
  --mount "type=bind,source=$KEY_DIR,target=/vault-key"
  --mount "type=bind,source=$CACHE,target=/cache,readonly"
  --mount "type=bind,source=$NAS,target=/rackstation,readonly,bind-propagation=rslave"
  --mount type=bind,source=/proc/stat,target=/telemetry/stat,readonly
  --mount type=bind,source=/proc/meminfo,target=/telemetry/meminfo,readonly)
docker run "${args[@]}" "${tls_args[@]}" "$IMAGE"
# Use the image's transport-aware health check. Managed TLS verifies its own
# CA and address; host-configured native TLS uses a credential-free readiness probe.
ready=no; scheme="$WEB_SCHEME"
for _ in $(seq 1 30); do
  if [[ "$(docker inspect -f '{{.State.Running}}' governarr 2>/dev/null || true)" == true ]]; then
    probe="$(docker exec governarr python /app/managed_tls.py probe 2>/dev/null || true)"
    if [[ "$probe" == http || "$probe" == https ]]; then ready=yes; scheme="$probe"; break; fi
  fi
  sleep 2
done
if [[ "$ready" != yes ]]; then
  docker rm -f governarr >/dev/null 2>&1 || true
  echo "Startup failed. Encrypted migration retained; run recovery or retry."
  exit 1
fi
# In an upgrade, the outer transaction commits after verifying the new container.
if [[ "${MC_UPGRADE_PENDING:-}" != yes ]]; then vaultctl commit; fi
echo "Open $scheme://$BIND:$PORT/ on your LAN (proxy mode uses your HTTPS proxy URL). Control mode: $MODE."
echo "Credential vault and separate key directory are private; back them up securely."
