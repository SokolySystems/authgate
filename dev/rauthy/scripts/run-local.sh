#!/usr/bin/env bash
# Run Rauthy locally in a Lima VM (macOS, no sudo):
#
#   brew install lima && limactl start default
#   AUTHGATE_STATE=~/.local/share/authgate-dev PORT=8091 scripts/run-local.sh
#
# Renders config if missing, then (re)starts container "$NAME" on 127.0.0.1:$PORT.
# Hiqlite data lives inside the VM ($VM_DATA): SQLite on the host share is not safe.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
state="${AUTHGATE_STATE:?set AUTHGATE_STATE}"
: "${PORT:=8091}" "${NAME:=rauthy}" "${VM:=default}" "${IMAGE:=ghcr.io/sebadob/rauthy:0.38.3}"
: "${VM_DATA:=rauthy-data-$NAME}"
export PUB_URL="${PUB_URL:-localhost:$PORT}"

[ -f "$state/config.toml" ] || "$here/scripts/render-config.sh"
# shellcheck disable=SC1091
. "$state/secrets.env"

vm() { limactl shell "$VM" -- "$@"; }
vm sh -c "mkdir -p ~/$VM_DATA && chmod 777 ~/$VM_DATA"   # container uid 10001
vm nerdctl rm -f "$NAME" >/dev/null 2>&1 || true
# Admin password reaches the container through an env file (0600), not the command line.
envfile="$state/container.env"
(umask 077; printf 'BOOTSTRAP_ADMIN_PASSWORD_PLAIN=%s\n' "$BOOTSTRAP_ADMIN_PASSWORD" > "$envfile")
# EXTRA_ENV: extra container variables, one VAR=value per line (e.g. HQL_BACKUP_CRON for a backup test).
[ -z "${EXTRA_ENV:-}" ] || printf '%s\n' "$EXTRA_ENV" >> "$envfile"
vm sh -c "nerdctl run -d --name '$NAME' --restart unless-stopped \
    -p 127.0.0.1:$PORT:8080 \
    --env-file '$envfile' \
    -v '$state/config.toml:/app/config.toml:ro' \
    -v '$state/bootstrap:/app/bootstrap:ro' \
    -v \"\$HOME/$VM_DATA:/app/data\" \
    '$IMAGE'" >/dev/null
for _ in $(seq 1 60); do
    curl -fsS "http://127.0.0.1:$PORT/auth/v1/health" >/dev/null 2>&1 && { echo "rauthy up: http://localhost:$PORT/auth/v1/"; exit 0; }
    sleep 1
done
echo "rauthy did not become healthy; logs:" >&2
vm nerdctl logs --tail 40 "$NAME" >&2
exit 1
