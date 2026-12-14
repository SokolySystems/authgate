#!/usr/bin/env bash
# Restore drill (local, Lima): start a second Rauthy from an S3 backup into an EMPTY data
# directory and check it serves the same signing keys as the original.
#
#   AUTHGATE_STATE=<state dir of the original> ORIGINAL=http://localhost:8091 \
#     S3_KEY=... S3_SECRET=... scripts/restore-drill.sh <backup object name>
#
# The state directory must hold the same secrets.env (encryption key) the backup was made
# with: S3 backups are encrypted with encryption.key_active. List backups with
#   aws s3 ls s3://<bucket>/
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
backup=${1:?usage: $0 <backup object name>}
: "${AUTHGATE_STATE:?}" "${ORIGINAL:?set ORIGINAL to the running original, e.g. http://localhost:8091}"
: "${PORT:=8094}" "${NAME:=rauthy-restore-drill}"
vm_data="rauthy-data-drill-$(date +%s)"   # always a fresh, empty directory

AUTHGATE_STATE="$AUTHGATE_STATE" PORT="$PORT" NAME="$NAME" VM_DATA="$vm_data" \
    EXTRA_ENV="HQL_BACKUP_RESTORE=s3:$backup" "$here/scripts/run-local.sh"

kids() { curl -fsS "$1/auth/v1/oidc/certs" | python3 -c 'import json,sys;print(" ".join(sorted(k["kid"] for k in json.load(sys.stdin)["keys"])))'; }
a=$(kids "$ORIGINAL"); b=$(kids "http://localhost:$PORT")
limactl shell "${VM:-default}" -- nerdctl stop "$NAME" >/dev/null
if [ "$a" = "$b" ]; then
    echo "restore drill OK: $(wc -w <<<"$b" | tr -d ' ') signing keys identical (VM data dir ~/$vm_data, container $NAME stopped)"
else
    echo "restore drill FAILED: signing keys differ" >&2; exit 1
fi
