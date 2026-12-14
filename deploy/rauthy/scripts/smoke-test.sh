#!/usr/bin/env bash
# Check a running instance: health, discovery, JWKS, and (if the client allows the password
# grant, local only) a real access token's shape.
#
#   AUTHGATE_STATE=~/.local/share/authgate-dev PORT=8091 scripts/smoke-test.sh
set -euo pipefail
state="${AUTHGATE_STATE:?set AUTHGATE_STATE}"
: "${PORT:=8091}" "${CLIENT_ID:=flightdeck-ipad}" "${ADMIN_EMAIL:=admin@authgate.test}"
base="${BASE:-http://localhost:$PORT}"
fail() { echo "FAIL: $*" >&2; exit 1; }

curl -fsS "$base/auth/v1/health" >/dev/null || fail "health $base/auth/v1/health"
echo "ok   health"
disc=$(curl -fsS "$base/auth/v1/.well-known/openid-configuration") || fail "discovery"
python3 - "$disc" "$base" <<'PY' || exit 1
import json, sys
d = json.loads(sys.argv[1]); base = sys.argv[2]
want_iss = base + "/auth/v1/"
assert d["issuer"] == want_iss, f"issuer {d['issuer']!r} != {want_iss!r} (note the trailing slash)"
assert "S256" in d.get("code_challenge_methods_supported", []), "no PKCE S256"
assert "EdDSA" in d.get("id_token_signing_alg_values_supported", []), "no EdDSA"
print("ok   discovery  issuer", d["issuer"])
print("     jwks_uri", d["jwks_uri"])
PY
jwks_uri=$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["jwks_uri"])' "$disc")
jwks=$(curl -fsS "$jwks_uri") || fail "jwks"
python3 -c 'import json,sys;k=json.loads(sys.argv[1])["keys"];assert any(x.get("crv")=="Ed25519" for x in k),"no Ed25519 key";print("ok   jwks",len(k),"keys")' "$jwks"

if grep -q '"password"' "$state/bootstrap/clients.json"; then
    # shellcheck disable=SC1091
    . "$state/secrets.env"
    tok=$(curl -fsS "$base/auth/v1/oidc/token" \
        --data-urlencode grant_type=password --data-urlencode "client_id=$CLIENT_ID" \
        --data-urlencode "username=$ADMIN_EMAIL" --data-urlencode "password=$BOOTSTRAP_ADMIN_PASSWORD" \
        --data-urlencode scope=openid) || fail "password grant (admin may require a passkey or a changed password)"
    python3 - "$tok" "$base/auth/v1/" "$CLIENT_ID" <<'PY'
import base64, json, sys
t = json.loads(sys.argv[1]); iss, aud = sys.argv[2], sys.argv[3]
def part(s, i):
    p = s.split(".")[i]; return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
h, c = part(t["access_token"], 0), part(t["access_token"], 1)
assert h["alg"] == "EdDSA" and h.get("typ") == "at+jwt", h
assert c["iss"] == iss, c["iss"]
assert c["aud"] == aud or aud in (c["aud"] if isinstance(c["aud"], list) else []), c["aud"]
print(f"ok   token  alg={h['alg']} typ={h['typ']} aud={c['aud']!r} expires_in={t['expires_in']} refresh={'refresh_token' in t}")
PY
else
    echo "skip token (password grant disabled on this client — the normal setting)"
fi
echo "all checks passed"
