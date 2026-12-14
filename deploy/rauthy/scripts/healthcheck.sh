#!/usr/bin/env bash
# External health check: run from another machine on a schedule; non-zero exit = alert.
#
#   AUTH_URL=https://<auth-domain> scripts/healthcheck.sh
set -euo pipefail
: "${AUTH_URL:?set AUTH_URL}"
base=${AUTH_URL%/}
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$base/auth/v1/health")
[ "$code" = 200 ] || { echo "health $code"; exit 1; }
iss=$(curl -fsS --max-time 10 "$base/auth/v1/.well-known/openid-configuration" | python3 -c 'import json,sys;print(json.load(sys.stdin)["issuer"])')
[ "$iss" = "$base/auth/v1/" ] || { echo "issuer $iss"; exit 1; }
n=$(curl -fsS --max-time 10 "$base/auth/v1/oidc/certs" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["keys"]))')
[ "$n" -ge 1 ] || { echo "jwks empty"; exit 1; }
# The admin UI must not be reachable from here (unless this machine is an operator address).
admin=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$base/auth/v1/admin")
echo "ok health=200 issuer=$iss keys=$n admin=$admin"
