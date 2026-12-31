#!/bin/bash
# Upgrade only Governarr / Media Companion, preserving the configured .env and persistent metrics.
set -euo pipefail
SRC="$(cd -- "$(dirname -- "$0")" && pwd)"
DEST="${1:-/mnt/user/appdata/media-companion}"
IMAGE=local/governarr:1.0.1
OLD=governarr-upgrade-backup
PREVIOUS=media-companion
if docker container inspect governarr >/dev/null 2>&1; then
  if docker container inspect media-companion >/dev/null 2>&1; then echo "Both containers exist; stop and review before upgrading."; exit 1; fi
  PREVIOUS=governarr
fi
[[ "$SRC" != "$DEST" && -d "$DEST" && -f "$DEST/.env" && -d "$DEST/state" ]] || { echo "Extract the upgrade into its own directory; existing appdata/.env/state must exist."; exit 1; }
getvar(){ grep -m1 -E "^$1=" "$DEST/.env" | cut -d= -f2- || true; }
[[ "$(getvar CONTROL_MODE)" == monitor ]] || { echo "Keep CONTROL_MODE=monitor before upgrading; no changes made."; exit 1; }
[[ "$(getvar TDARR_CONTROL_VERIFIED)" == no && "$(getvar ALLOW_AUTO_INCREASE)" == no ]] || { echo "Set the Tdarr control interlocks to no before upgrading."; exit 1; }
[[ -z "$(getvar MAINTENANCE_MODE)" || "$(getvar MAINTENANCE_MODE)" == review ]] || { echo "Set MAINTENANCE_MODE=review before upgrade."; exit 1; }
for scope in TDARR_TRANSCODEGPU_VERIFIED TDARR_HEALTHCHECKCPU_VERIFIED TDARR_HEALTHCHECKGPU_VERIFIED TDARR_FLEET_CONTROL_VERIFIED; do [[ "$(getvar "$scope")" != yes ]] || { echo "Disable additional verified worker scopes before upgrading."; exit 1; }; done
if [[ -e "$DEST/state/control-access.json" ]]; then
  [[ ! -L "$DEST/state/control-access.json" ]] && ! grep -Eq '"mode"[[:space:]]*:[[:space:]]*"(manual|auto)"' "$DEST/state/control-access.json" || { echo "Revoke all guided write grants in Control access before upgrading."; exit 1; }
fi
if [[ -e "$DEST/state/managed-https.json" ]]; then
  [[ ! -L "$DEST/state/managed-https.json" ]] && ! grep -Eq '"deadline"[[:space:]]*:[[:space:]]*[0-9]+' "$DEST/state/managed-https.json" || { echo "Confirm or cancel the active HTTPS trial before upgrading."; exit 1; }
fi
docker container inspect "$PREVIOUS" >/dev/null
if docker container inspect "$OLD" >/dev/null 2>&1; then echo "An upgrade backup container already exists; stop and review."; exit 1; fi
echo "Building new image while the old companion continues running..."
docker build -t "$IMAGE" "$SRC"
KEY_DIR="$DEST-vault-key"
vaultctl(){ docker run --rm --network none --user 0:0 --entrypoint python   --mount "type=bind,source=$DEST,target=/config"   --mount "type=bind,source=$KEY_DIR,target=/vault-key"   "$IMAGE" /app/vaultctl.py --state /config/state --env /config/.env --key-dir /vault-key "$@"; }
BACKUP="$DEST/.upgrade-backups/$(date +%Y%m%d-%H%M%S)"
umask 077
mkdir -p "$BACKUP"
for f in companion.py operations.py settings.py custom.py notifications.py worker_schedule.py vault.py vaultctl.py external_api.py automation.py community.py control_access.py identity.py hub.py managed_tls.py platform_ops.py federated.py network_ops.py PLATFORM.md platform_recovery.py agent enable-https.sh HTTPS.md requirements.txt Dockerfile install.sh .dockerignore .env.example README.md SECURITY.md API.md AUTOMATION.md CONTROL_ACCESS.md COMMUNITY.md IDENTITY.md INFRASTRUCTURE.md static tests integrations; do
  if [[ -e "$DEST/$f" ]]; then cp -a "$DEST/$f" "$BACKUP/"; fi
done
echo "Backing up old code; leaving .env and state unchanged."
cp -a "$SRC/companion.py" "$SRC/operations.py" "$SRC/settings.py" "$SRC/custom.py" "$SRC/notifications.py" "$SRC/worker_schedule.py" "$SRC/vault.py" "$SRC/vaultctl.py" "$SRC/external_api.py" "$SRC/automation.py" "$SRC/community.py" "$SRC/control_access.py" "$SRC/identity.py" "$SRC/hub.py" "$SRC/managed_tls.py" "$SRC/platform_ops.py" "$SRC/federated.py" "$SRC/network_ops.py" "$SRC/platform_recovery.py" "$SRC/PLATFORM.md" "$SRC/enable-https.sh" "$SRC/HTTPS.md" "$SRC/requirements.txt" "$SRC/Dockerfile" "$SRC/install.sh" "$SRC/.dockerignore" "$SRC/.env.example" "$SRC/README.md" "$SRC/SECURITY.md" "$SRC/API.md" "$SRC/AUTOMATION.md" "$SRC/CONTROL_ACCESS.md" "$SRC/COMMUNITY.md" "$SRC/IDENTITY.md" "$SRC/INFRASTRUCTURE.md" "$SRC/upgrade.sh" "$DEST/"
cp -a "$SRC/static/." "$DEST/static/"
mkdir -p "$DEST/tests" "$DEST/integrations";cp -a "$SRC/tests/." "$DEST/tests/"
cp -a "$SRC/integrations/." "$DEST/integrations/"
mkdir -p "$DEST/agent"; cp -a "$SRC/agent/." "$DEST/agent/"
# The backup container remains available until the new app has passed its HTTP health check.
rollback(){ local rc=$?; trap - ERR; echo "Upgrade failed; restoring prior companion when possible."
if [[ -f "$DEST/state/credentials.vault" && -d "$KEY_DIR" ]]; then
  status_json="$(vaultctl status)" || { echo "Vault status unavailable; old container left stopped for recovery."; exit "$rc"; }
  if grep -q '"migration_pending": true' <<< "$status_json"; then
    vaultctl rollback || { echo "Encrypted rollback failed; old container is left stopped. Recover locally."; exit "$rc"; }
  fi
fi
if docker container inspect "$OLD" >/dev/null 2>&1; then
  if docker container inspect governarr >/dev/null 2>&1; then docker rm -f governarr || true; fi
  docker rename "$OLD" "$PREVIOUS" || true
  docker update --restart unless-stopped "$PREVIOUS" || true
  docker start "$PREVIOUS" || true
else
  docker update --restart unless-stopped "$PREVIOUS" >/dev/null 2>&1 || true
  docker start "$PREVIOUS" >/dev/null 2>&1 || true
fi
cp -a "$BACKUP/." "$DEST/" || true
echo "Old source backup: $BACKUP"; exit "$rc"; }
trap rollback ERR
docker update --restart no "$PREVIOUS" >/dev/null
docker stop "$PREVIOUS" >/dev/null
docker rename "$PREVIOUS" "$OLD"
(cd "$DEST" && MC_USE_LOCAL_IMAGE=yes MC_UPGRADE_PENDING=yes bash install.sh)
# install.sh has already verified the HTTP(S) health endpoint. Commit only after successful startup.
vaultctl commit
trap - ERR
docker rm "$OLD" >/dev/null
echo "Upgrade complete. Sign in with your existing credentials."
echo "Old code: $BACKUP ; integration credentials migrated into the encrypted vault."
echo "The prior Docker container was removed to eliminate its old plaintext environment. Review live telemetry before enabling control."
