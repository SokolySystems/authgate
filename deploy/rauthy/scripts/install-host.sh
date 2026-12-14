#!/usr/bin/env bash
# Install or re-apply Rauthy on a Debian 13 host behind Cloudflare (safe to re-run).
#
#   DOMAIN=<auth-domain> ADMIN_FROM=<ip>[,<ip>...] ADMIN_EMAIL=<email> \
#     scripts/install-host.sh <ssh-target> [--tls-dir <dir>]
#
# --tls-dir: a directory with origin.pem / origin.key (Cloudflare Origin CA certificate for
# DOMAIN). Needed on the first run; later runs keep the installed certificate.
# Optional env: RAUTHY_IMAGE, REDIRECT_URIS, CLIENT_ID, CLIENT_NAME, REFRESH_TOKEN_LIFETIME,
# SMTP_URL / SMTP_FROM, S3_BUCKET / S3_REGION (S3_KEY / S3_SECRET are asked for on the host, see
# RUNBOOK.md).
#
# Secrets are generated ON THE HOST (/etc/authgate/secrets.env, root 0600) and never copied
# back. Keep a copy of the encryption key elsewhere (RUNBOOK.md): backups are useless without it.
# Not done here: creating the instance, its firewall, DNS.
# shellcheck disable=SC2016  # remote commands are single-quoted on purpose: they expand on the host
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
host=${1:?usage: $0 <ssh-target> [--tls-dir <dir>]}; shift
tls_dir=""
while [ $# -gt 0 ]; do
    case $1 in --tls-dir) tls_dir=$2; shift 2 ;; *) echo "unknown argument $1"; exit 2 ;; esac
done
: "${DOMAIN:?set DOMAIN}" "${ADMIN_FROM:?set ADMIN_FROM (operator IPs allowed to open the admin UI)}"
: "${ADMIN_EMAIL:?set ADMIN_EMAIL}"
: "${RAUTHY_IMAGE:=ghcr.io/sebadob/rauthy:0.38.3}"
: "${REDIRECT_URIS:=flightdeck://oauth/callback}"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
run() { "${SSH[@]}" "$host" "$@"; }

admin_regex=$(python3 - "$ADMIN_FROM" <<'PY'
import ipaddress, re, sys
ips = [s.strip() for s in sys.argv[1].split(",") if s.strip()]
for ip in ips:
    ipaddress.ip_address(ip)  # single addresses only; raises on anything else
print("|".join(re.escape(ip) for ip in ips))
PY
) || { echo "ADMIN_FROM must be single IP addresses, comma separated"; exit 1; }

echo "==> [1/7] preflight $host"
for _ in $(seq 1 30); do run true 2>/dev/null && break; sleep 5; done
run 'command -v cloud-init >/dev/null && sudo cloud-init status --wait >/dev/null 2>&1 || true'
run 'set -e; . /etc/os-release; echo "$PRETTY_NAME $(uname -m)"; [ "$ID" = debian ]; sudo -n true'

echo "==> [2/7] base system (swap, podman, caddy, unattended upgrades)"
run 'set -e; S=/usr/sbin
  if ! sudo $S/swapon --show | grep -q /swapfile; then
    [ -f /swapfile ] || sudo fallocate -l 1G /swapfile
    sudo chmod 600 /swapfile; sudo $S/mkswap /swapfile >/dev/null; sudo $S/swapon /swapfile
  fi
  grep -q "^/swapfile" /etc/fstab || echo "/swapfile none swap sw 0 0" | sudo tee -a /etc/fstab >/dev/null
  export DEBIAN_FRONTEND=noninteractive
  sudo -E apt-get -o DPkg::Lock::Timeout=300 update -qq
  sudo -E apt-get -o DPkg::Lock::Timeout=300 install -y -qq podman caddy curl python3 openssl unattended-upgrades >/dev/null
  sudo systemctl enable --now unattended-upgrades >/dev/null 2>&1'

echo "==> [3/7] image $RAUTHY_IMAGE"
run "sudo podman pull -q '$RAUTHY_IMAGE' >/dev/null && sudo podman image inspect --format '{{.Digest}}' '$RAUTHY_IMAGE'"

echo "==> [4/7] configuration (secrets generated on the host)"
tmp=$(run 'mktemp -d')
tar -C "$here" -cf - config.toml.tmpl bootstrap/clients.json.tmpl scripts/render-config.sh | run "tar -C $tmp -xf -"
run "set -e; sudo install -d -m 0700 /etc/authgate; sudo install -d -m 0700 -o 10001 -g 10001 /var/lib/authgate
  sudo env AUTHGATE_STATE=/etc/authgate PUB_URL='$DOMAIN' PUBLIC_SCHEME=https PROXY_MODE=true \
    TRUSTED_PROXIES='10.88.0.1/32 127.0.0.1/32' PEER_IP_HEADER=CF-Connecting-IP RP_ID='$DOMAIN' \
    ADMIN_EMAIL='$ADMIN_EMAIL' REDIRECT_URIS='$REDIRECT_URIS' CLIENT_ID='${CLIENT_ID:-flightdeck-ipad}' \
    CLIENT_NAME='${CLIENT_NAME:-Flight Deck iPad}' REFRESH_TOKEN_LIFETIME='${REFRESH_TOKEN_LIFETIME:-2d}' \
    SMTP_URL='${SMTP_URL:-}' SMTP_FROM='${SMTP_FROM:-authgate <noreply@$DOMAIN>}' \
    S3_BUCKET='${S3_BUCKET:-}' S3_REGION='${S3_REGION:-us-east-2}' \
    bash $tmp/scripts/render-config.sh >/dev/null
  rm -rf $tmp
  # The first-start admin password: only while the data directory is empty.
  if sudo test -z \"\$(sudo ls -A /var/lib/authgate)\"; then
    sudo sh -c '. /etc/authgate/secrets.env; umask 077; printf \"BOOTSTRAP_ADMIN_PASSWORD_PLAIN=%s\n\" \"\$BOOTSTRAP_ADMIN_PASSWORD\" > /etc/authgate/container.env'
  else
    sudo sh -c 'umask 077; : > /etc/authgate/container.env'
  fi
  sudo chown -R 10001:10001 /etc/authgate/config.toml /etc/authgate/bootstrap
  echo ok"

echo "==> [5/7] TLS certificate"
if [ -n "$tls_dir" ]; then
    a=$(openssl x509 -in "$tls_dir/origin.pem" -noout -pubkey | openssl sha256 | awk '{print $NF}')
    b=$(openssl pkey -in "$tls_dir/origin.key" -pubout | openssl sha256 | awk '{print $NF}')
    [ "$a" = "$b" ] || { echo "REFUSING: origin.key does not match origin.pem"; exit 1; }
    san=$(openssl x509 -in "$tls_dir/origin.pem" -noout -ext subjectAltName)
    grep -q "DNS:$DOMAIN" <<<"$san" || { echo "REFUSING: certificate is not for $DOMAIN"; exit 1; }
    run "sudo install -d -m 0750 -o root -g caddy /etc/caddy/tls"
    run "sudo install -m 0644 -o root -g caddy /dev/stdin /etc/caddy/tls/$DOMAIN.pem" < "$tls_dir/origin.pem"
    run "sudo install -m 0640 -o root -g caddy /dev/stdin /etc/caddy/tls/$DOMAIN.key" < "$tls_dir/origin.key"
fi
run "sudo test -s /etc/caddy/tls/$DOMAIN.pem -a -s /etc/caddy/tls/$DOMAIN.key" \
    || { echo "no certificate on the host: pass --tls-dir"; exit 1; }

echo "==> [6/7] systemd unit and Caddy"
sed "s#@@RAUTHY_IMAGE@@#$RAUTHY_IMAGE#" "$here/host/rauthy.service" | run 'sudo tee /etc/systemd/system/rauthy.service >/dev/null'
sed -e "s#@@DOMAIN@@#$DOMAIN#g" -e "s#@@ADMIN_FROM_REGEX@@#$admin_regex#" "$here/host/Caddyfile.tmpl" | run 'cat > /tmp/Caddyfile'
run 'set -e; sudo caddy validate --config /tmp/Caddyfile --adapter caddyfile >/dev/null 2>&1 || { sudo caddy validate --config /tmp/Caddyfile --adapter caddyfile; exit 1; }
  sudo install -m 0644 /tmp/Caddyfile /etc/caddy/Caddyfile; rm -f /tmp/Caddyfile
  sudo systemctl daemon-reload
  sudo systemctl enable rauthy caddy >/dev/null 2>&1
  sudo systemctl restart rauthy; sudo systemctl reload-or-restart caddy'

echo "==> [7/7] verify on the host"
run "set -e
  for i in \$(seq 1 60); do curl -fsS -o /dev/null http://127.0.0.1:8080/auth/v1/health && break; sleep 2; done
  curl -fsS -o /dev/null http://127.0.0.1:8080/auth/v1/health
  iss=\$(curl -fsS --resolve $DOMAIN:443:127.0.0.1 -k https://$DOMAIN/auth/v1/.well-known/openid-configuration | python3 -c 'import json,sys;print(json.load(sys.stdin)[\"issuer\"])')
  [ \"\$iss\" = 'https://$DOMAIN/auth/v1/' ] || { echo \"issuer \$iss\"; exit 1; }
  echo \"issuer \$iss\"
  # First start done: the bootstrap password is no longer needed in the container env.
  sudo sh -c 'umask 077; : > /etc/authgate/container.env'"
echo "done. Admin password: sudo grep BOOTSTRAP_ADMIN_PASSWORD /etc/authgate/secrets.env (on the host)"
