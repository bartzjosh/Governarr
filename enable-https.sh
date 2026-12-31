#!/bin/bash
# Native HTTPS setup for the already-installed Governarr v1.0.1 container.
# No new image, DNS, firewall rule or proxy. Generate keys on the Unraid host.
set -Eeuo pipefail
umask 077
die(){ echo "ERROR: $*" >&2; exit 1; }
make_certs(){
  local work="$1" bind="$2" id="$3"
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 400 \
    -subj "/CN=Governarr local CA $id" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
  openssl req -new -newkey rsa:3072 -nodes -sha256 \
    -subj "/CN=$bind" -keyout "$work/server.key" \
    -out "$work/server.csr" >/dev/null 2>&1
  cat > "$work/leaf.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:$bind
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" \
    -CAkey "$work/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
    -sha256 -days 365 -extfile "$work/leaf.ext" -out "$work/server.pem" >/dev/null 2>&1
  openssl verify -CAfile "$work/ca.pem" -purpose sslserver -verify_ip "$bind" "$work/server.pem" >/dev/null
  # One-time CA: do not leave a general-purpose signing key behind.
  rm -f -- "$work/ca.key" "$work/server.csr" "$work/leaf.ext"
  openssl x509 -in "$work/ca.pem" -outform DER -out "$work/ca.cer"
}
main(){
  [[ "$(id -u)" == 0 ]] || die "Run from the Unraid root terminal."
  [[ $# -le 2 ]] || die "Usage: bash $0 [appdata_directory] [--renew-local-ca]"
  local dest="${1:-/mnt/user/appdata/media-companion}" renew="${2:-}"
  [[ -z "$renew" || "$renew" == --renew-local-ca ]] || die "Unknown option."
  [[ "$dest" == /mnt/* && -d "$dest" && ! -L "$dest" ]] || die "Select the existing Governarr appdata directory."
  dest="$(cd -- "$dest" && pwd -P)"
  [[ "$dest" == /mnt/* && -f "$dest/install.sh" && -f "$dest/.env" && ! -L "$dest/.env" ]] || die "Existing install.sh and .env required."
  cd -- "$dest"
  for exe in openssl docker curl flock awk grep install mktemp cmp; do command -v "$exe" >/dev/null || die "Missing $exe."; done
  exec 9>"$dest/.https-setup.lock"
  flock -n 9 || die "Another HTTPS setup is in progress."
  getvar(){ grep -m1 -E "^$1=" .env | cut -d= -f2- || true; }
  local bind port mode
  bind="$(getvar BIND_IP)"; port="$(getvar UI_PORT)"; mode="$(getvar UI_TLS_MODE)"
  [[ "$port" == 8788 ]] || die "Expected Governarr UI port 8788."
  # Restrict this helper to private IPv4 LAN addresses, not a public address or all interfaces.
  [[ "$bind" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || die "BIND_IP must be a private IPv4 address."
  local a b c d
  a=$((10#${BASH_REMATCH[1]})); b=$((10#${BASH_REMATCH[2]})); c=$((10#${BASH_REMATCH[3]})); d=$((10#${BASH_REMATCH[4]}))
  ((a<=255 && b<=255 && c<=255 && d<=255)) || die "Invalid IP address."
  ((a==10 || (a==172 && b>=16 && b<=31) || (a==192 && b==168))) || die "Only private LAN addresses are supported."
  [[ "$bind" == "$a.$b.$c.$d" ]] || die "Use canonical dotted-decimal IPv4."
  [[ "$(getvar CONTROL_MODE)" == monitor && "$(getvar TDARR_CONTROL_VERIFIED)" != yes && "$(getvar ALLOW_AUTO_INCREASE)" != yes ]] || die "Disable legacy automatic Tdarr control first."
  [[ -z "$(getvar MAINTENANCE_MODE)" || "$(getvar MAINTENANCE_MODE)" == review ]] || die "Set legacy maintenance to review first."
  for scope in TDARR_TRANSCODEGPU_VERIFIED TDARR_HEALTHCHECKCPU_VERIFIED TDARR_HEALTHCHECKGPU_VERIFIED TDARR_FLEET_CONTROL_VERIFIED; do
    [[ "$(getvar "$scope")" != yes ]] || die "Disable legacy extra worker write grants first."
  done
  if [[ -e state/control-access.json ]]; then
    [[ -f state/control-access.json && ! -L state/control-access.json ]] || die "Unsafe control access file."
    ! grep -Eq '"mode"[[:space:]]*:[[:space:]]*"(manual|auto)"' state/control-access.json || die "In Control access revoke active write grants before recreating the container."
  fi
  [[ -f state/credentials.vault && -d "$dest-vault-key" && ! -L state && ! -L "$dest-vault-key" ]] || die "Install/upgrade v1.0.1 and finish the credential vault migration first."
  if [[ -f state/managed-https.json ]] && grep -Eq '"active"[[:space:]]*:[[:space:]]*"[0-9a-f]{24}"' state/managed-https.json; then die "Managed HTTPS is already configured in the GUI. Use Security to renew or disable it."; fi
  [[ "$(getvar SESSION_COOKIE_SECURE)" != yes || "$mode" == native ]] || die "Existing secure proxy configuration detected. Use that proxy instead."
  if [[ "$mode" == native ]]; then
    [[ "$renew" == --renew-local-ca && "$(getvar TLS_CERT_HOST_PATH)" == "$dest-tls/"* ]] || die "Already using native TLS. For this helper's own local CA renewal, rerun with --renew-local-ca."
  else
    [[ -z "$mode" || "$mode" == off ]] || die "An existing proxy/TLS configuration was detected; not replacing it."
    [[ -z "$renew" ]] || die "Renewal is only for a previously configured local CA."
  fi
  # Exact installed image and original container ID; never rebuild or switch versions.
  local old_id old_image image_id
  old_id="$(docker inspect -f '{{.Id}}' governarr)" || die "Running Governarr container required."
  [[ "$(docker inspect -f '{{.State.Running}}' "$old_id")" == true ]] || die "Start existing Governarr before changing TLS."
  [[ "$(docker inspect -f '{{.Config.Image}}' "$old_id")" == local/governarr:1.0.1 ]] || die "Upgrade to v1.0.1 first."
  old_image="$(docker inspect -f '{{.Image}}' "$old_id")"
  image_id="$(docker image inspect -f '{{.Id}}' local/governarr:1.0.1)"
  [[ "$image_id" == "$old_image" ]] || die "The local tag no longer matches the running container."
  [[ "$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$old_id")" == unless-stopped ]] || die "Unexpected restart policy; review the installation first."
  ! docker container inspect media-companion >/dev/null 2>&1 || die "A second legacy container exists."
  grep -q 'IMAGE=local/governarr:1.0.1' install.sh || die "Unexpected installer version."

  echo "Configure Governarr native HTTPS at https://$bind:$port/."
  echo "Only the Governarr container will be recreated; appdata and the vault stay in place."
  echo "A new LAN-only CA will be generated; trust its public certificate on your client after fingerprint verification."
  echo "The signing key is not retained. The HTTPS certificate expires after 365 days."
  read -r -p 'Type ENABLE to proceed: ' answer
  [[ "$answer" == ENABLE ]] || die "No container or configuration changes made."

  local stamp id work certbase certdir pub backup old_name old_env new_env
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  id="$stamp-$(openssl rand -hex 3)"
  certbase="$dest-tls"
  certdir="$certbase/$id"
  pub="$dest/governarr-local-ca-$id.cer"
  backup="$dest/.https-backups/$id"
  old_name="governarr-before-https-$id"
  [[ ! -e "$certbase" || ( -d "$certbase" && ! -L "$certbase" ) ]] || die "Unsafe TLS folder."
  [[ ! -e "$dest/.https-backups" || ( -d "$dest/.https-backups" && ! -L "$dest/.https-backups" ) ]] || die "Unsafe backup folder."
  [[ ! -e "$certdir" && ! -e "$pub" && ! -e "$backup" ]] || die "Generated path already exists."
  work="$(mktemp -d /tmp/governarr-tls.XXXXXXXX)"
  old_env="$backup/.env"
  new_env="$backup/.env.https"
  local rollback_needed=0 success=0 replacement_started=0
  cleanup(){
    local rc=$?
    trap - EXIT INT TERM
    set +e
    if (( rollback_needed && ! success )); then
      echo "HTTPS startup/verification failed; attempting to restore the original container and .env." >&2
      local current
      current="$(docker inspect -f '{{.Id}}' governarr 2>/dev/null)"
      if (( replacement_started )) && [[ -n "$current" && "$current" != "$old_id" ]]; then
        if [[ "$(docker inspect -f '{{.Image}}' "$current" 2>/dev/null)" == "$old_image" && "$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/state"}}{{.Source}}{{end}}{{end}}' "$current" 2>/dev/null)" == "$dest/state" ]]; then
          docker rm -f "$current" >/dev/null 2>&1 || echo "Could not remove failed replacement." >&2
        else
          echo "Unexpected container now named governarr. It was not removed; inspect Docker." >&2
        fi
      fi
      if [[ -f "$old_env" ]]; then
        cp -p -- "$old_env" "$backup/.env.restore" && mv -f -- "$backup/.env.restore" "$dest/.env" || echo "Restore .env manually from $old_env" >&2
      fi
      if [[ "$(docker inspect -f '{{.Name}}' "$old_id" 2>/dev/null)" == "/$old_name" ]]; then
        docker rename "$old_id" governarr || echo "Restore original container name manually." >&2
      fi
      docker update --restart unless-stopped "$old_id" >/dev/null 2>&1
      docker start "$old_id" >/dev/null 2>&1 || echo "Original container did not restart; inspect Docker locally." >&2
      if [[ "$mode" == native ]]; then
        echo "Old HTTPS configuration restored if Docker restarted successfully." >&2
      else
        for _ in $(seq 1 20); do
          if [[ "$(curl -fsS --noproxy '*' --connect-timeout 1 --max-time 2 "http://$bind:$port/healthz" 2>/dev/null)" == '{"status":"up"}' ]]; then
            echo "Original HTTP health check passed." >&2; break
          fi
          sleep 1
        done
      fi
    fi
    rm -rf -- "$work"
    exit "$rc"
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  make_certs "$work" "$bind" "$id"
  install -d -m 700 "$certbase" "$certdir" "$backup"
  # Docker mounts only these two files, not the CA or private directory.
  install -m 444 "$work/server.pem" "$certdir/server.pem"
  install -m 400 -o 99 -g 100 "$work/server.key" "$certdir/server.key"
  install -m 444 "$work/ca.pem" "$certdir/ca.pem"
  install -m 644 "$work/ca.cer" "$pub"
  cp -p -- .env "$old_env"; chmod 600 "$old_env"
  awk '!/^(UI_TLS_MODE|SESSION_COOKIE_SECURE|TLS_CERT_HOST_PATH|TLS_KEY_HOST_PATH)=/' .env > "$new_env"
  printf '\nUI_TLS_MODE=native\nSESSION_COOKIE_SECURE=yes\nTLS_CERT_HOST_PATH=%s\nTLS_KEY_HOST_PATH=%s\n' "$certdir/server.pem" "$certdir/server.key" >> "$new_env"
  chmod 600 "$new_env"
  # Restore exact original config/container on any failure from here forward.
  rollback_needed=1
  docker update --restart no "$old_id" >/dev/null
  docker stop "$old_id" >/dev/null
  docker rename "$old_id" "$old_name"
  mv -f -- "$new_env" .env
  replacement_started=1
  MC_USE_LOCAL_IMAGE=yes bash install.sh
  # Unlike the installer's unauthenticated readiness probe, verify the trust chain,
  # IP SAN and health endpoint together using the newly issued CA, with no -k.
  local health
  health="$(curl --cacert "$certdir/ca.pem" --noproxy '*' --connect-timeout 3 --max-time 10 -fsS "https://$bind:$port/healthz")"
  [[ "$health" == '{"status":"up"}' ]] || die "Verified TLS health response was unexpected."
  success=1
  docker rm "$old_id" >/dev/null || echo "Old stopped container $old_name remains; do not start it alongside Governarr."
  echo
  echo "HTTPS health check PASSED: https://$bind:$port/"
  echo "Public CA certificate: $pub"
  echo "Verify its SHA-256 fingerprint before importing it on your client:"
  openssl x509 -in "$certdir/ca.pem" -noout -fingerprint -sha256
  echo "Certificate expiration:"
  openssl x509 -in "$certdir/server.pem" -noout -enddate
  echo "Sign in only after trusting the public CA on your client. Keep server.key private."
  echo "Configuration backup: $old_env"
  echo "Renew before expiration with: bash $0 '$dest' --renew-local-ca"
  echo "Renewal generates a new CA; remove old CA trust after changing certificates."
  exit 0
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
