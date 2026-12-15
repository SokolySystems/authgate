#!/usr/bin/env bash
# shellcheck disable=SC2153  # SECRET_*/ENC_* come from the sourced secrets.env
# Render config.toml and bootstrap/clients.json into a state directory.
#
#   AUTHGATE_STATE=~/.local/share/authgate-dev scripts/render-config.sh
#
# Secrets (raft/api secrets, encryption key, bootstrap admin password) are generated once
# into $AUTHGATE_STATE/secrets.env (0600) and reused on every later render: the encryption
# key protects data already in the database, so it must never change silently.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
state="${AUTHGATE_STATE:?set AUTHGATE_STATE to the state directory}"

: "${PUB_URL:=localhost:8091}"                 # host[:port] users see, no scheme
: "${PUBLIC_SCHEME:=http}"                     # http for local, https behind a TLS proxy
: "${PROXY_MODE:=false}"
: "${RP_ID:=${PUB_URL%%:*}}"
: "${RP_ORIGIN:=${PUBLIC_SCHEME}://${PUB_URL}}"
: "${ADMIN_EMAIL:=admin@authgate.test}"
: "${SMTP_FROM:=authgate <noreply@authgate.test>}"
: "${SMTP_URL:=}"
: "${CLIENT_ID:=flightdeck-ipad}"
: "${CLIENT_NAME:=Flight Deck iPad}"
: "${REDIRECT_URIS:=flightdeck://oauth/callback}"   # space separated
: "${ALLOW_PASSWORD_GRANT:=0}"                 # 1 only for local token tests
: "${TRUSTED_PROXIES:=}"                       # e.g. 127.0.0.1/32 behind a local Caddy
: "${HTTP_WORKERS:=1}"
: "${PEER_IP_HEADER:=}"
: "${REFRESH_TOKEN_LIFETIME:=30d}"             # pilots fly weeks apart; Rauthy's default is 2d
: "${WEB_CLIENT_ID:=flightdeck-web}"
: "${WEB_REDIRECT_URIS:=}"                     # space separated; empty = no web client
: "${WEB_ORIGINS:=}"                           # space separated, for CORS on the token endpoint
: "${S3_BUCKET:=}"                             # empty = local backups only
: "${S3_REGION:=us-east-2}"
: "${S3_URL:=https://s3.${S3_REGION}.amazonaws.com}"

umask 077
mkdir -p "$state/bootstrap"
secrets="$state/secrets.env"
rand() { python3 -c "import secrets,sys;print(secrets.token_urlsafe(int(sys.argv[1]))[:int(sys.argv[2])])" "$1" "$2"; }
if [ ! -f "$secrets" ]; then
    {
        echo "SECRET_RAFT=$(rand 48 48)"
        echo "SECRET_API=$(rand 48 48)"
        echo "ENC_KEY_ID=$(python3 -c 'import secrets,string;a=string.ascii_letters+string.digits;print("".join(secrets.choice(a) for _ in range(8)))')"
        echo "ENC_KEY=$(python3 -c 'import secrets,base64;print(base64.b64encode(secrets.token_bytes(32)).decode())')"
        echo "BOOTSTRAP_ADMIN_PASSWORD=$(rand 24 24)"
    } > "$secrets"
    echo "generated $secrets"
fi
# shellcheck disable=SC1090  # defines SECRET_RAFT, SECRET_API, ENC_KEY_ID, ENC_KEY
. "$secrets"

s3_block=""
if [ -n "$S3_BUCKET" ]; then
    : "${S3_KEY:?S3_BUCKET set: also set S3_KEY and S3_SECRET (or put them in secrets.env)}"
    : "${S3_SECRET:?}"
    s3_block="s3_url = \"$S3_URL\"\ns3_bucket = \"$S3_BUCKET\"\ns3_region = \"$S3_REGION\"\ns3_path_style = false\ns3_key = \"$S3_KEY\"\ns3_secret = \"$S3_SECRET\"\n"
fi
proxies=""
if [ -n "$TRUSTED_PROXIES" ]; then
    read -r -a proxy_list <<<"$TRUSTED_PROXIES"
    proxies=$(printf '"%s", ' "${proxy_list[@]}"); proxies=${proxies%, }
fi
smtp_block=""
[ -n "$SMTP_URL" ] && smtp_block="smtp_url = \"$SMTP_URL\"\n"
read -r -a uri_list <<<"$REDIRECT_URIS"
uris=$(printf '"%s", ' "${uri_list[@]}"); uris=${uris%, }
flows='"authorization_code", "refresh_token"'
[ "$ALLOW_PASSWORD_GRANT" = 1 ] && flows="$flows, \"password\""

render() {
    python3 - "$1" "$2" <<'PY'
import os, re, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()
for k, v in os.environ.items():
    if k.startswith("R_"):
        text = text.replace("@@" + k[2:] + "@@", v.replace("\\n", "\n") if k in ("R_SMTP_BLOCK", "R_S3_BLOCK") else v)
left = re.findall(r"@@[A-Z_]+@@", "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#")))
if left:
    sys.exit(f"unfilled placeholder in {src}: {sorted(set(left))}")
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, text.encode()); os.close(fd)
PY
}
export R_ADMIN_EMAIL="$ADMIN_EMAIL" R_SECRET_RAFT="$SECRET_RAFT" R_SECRET_API="$SECRET_API" \
    R_SMTP_BLOCK="$smtp_block" R_SMTP_FROM="$SMTP_FROM" R_ENC_KEY_ID="$ENC_KEY_ID" R_ENC_KEY="$ENC_KEY" \
    R_PUB_URL="$PUB_URL" R_PROXY_MODE="$PROXY_MODE" R_RP_ID="$RP_ID" R_RP_ORIGIN="$RP_ORIGIN" \
    R_S3_BLOCK="$s3_block" R_TRUSTED_PROXIES="$proxies" R_HTTP_WORKERS="$HTTP_WORKERS" R_PEER_IP_HEADER="$PEER_IP_HEADER" \
    R_REFRESH_TOKEN_LIFETIME="$REFRESH_TOKEN_LIFETIME" \
    R_CLIENT_ID="$CLIENT_ID" R_CLIENT_NAME="$CLIENT_NAME" R_REDIRECT_URIS="$uris" R_FLOWS="$flows"
render "$here/config.toml.tmpl" "$state/config.toml"
render "$here/bootstrap/clients.json.tmpl" "$state/bootstrap/clients.json"
if [ -n "$WEB_REDIRECT_URIS" ]; then
    # Same settings as the app client; the relay accepts both ids (OIDC_AUDIENCE is a list).
    python3 - "$state/bootstrap/clients.json" "$WEB_CLIENT_ID" "$WEB_REDIRECT_URIS" "$WEB_ORIGINS" <<'PY'
import json, os, sys
path, cid, uris, origins = sys.argv[1:]
clients = json.load(open(path))
web = dict(clients[0], id=cid, name="Flight Deck Web", redirect_uris=uris.split(),
           allowed_origins=origins.split() or None)
clients.append(web)
fd = os.open(path, os.O_WRONLY | os.O_TRUNC, 0o600)
os.write(fd, json.dumps(clients, indent=2).encode()); os.close(fd)
PY
fi
echo "rendered $state/config.toml and $state/bootstrap/clients.json (issuer ${PUBLIC_SCHEME}://${PUB_URL}/auth/v1/)"
