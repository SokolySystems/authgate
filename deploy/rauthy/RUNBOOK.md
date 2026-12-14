# authgate Rauthy — runbook

Host: one small Lightsail instance (Debian 13), Rauthy in podman on 127.0.0.1:8080, Caddy on 443
with a Cloudflare Origin CA certificate, firewall: 443 from Cloudflare only, 22 from operator IPs.
Files on the host: `/etc/authgate/` (config, secrets, root 0600), `/var/lib/authgate/` (database).

## First install

1. Instance (AWS profile `pilot`, region us-east-2), static IP, firewall:
   443 open to Cloudflare's published ranges only, 22 to your IP only (Lightsail port rules).
2. DNS: proxied A/AAAA record for the auth domain; Origin CA certificate for it (origin.pem/.key).
3. `DOMAIN=… ADMIN_FROM=<your-ip> ADMIN_EMAIL=… scripts/install-host.sh admin@<ip> --tls-dir <dir>`
4. Backups: on the host append the bucket-only key to `/etc/authgate/secrets.env`
   (`S3_KEY=…`, `S3_SECRET=…`), re-run step 3 with `S3_BUCKET=<bucket>`.
5. **Copy `/etc/authgate/secrets.env` to the password manager.** The encryption key in it is the
   only way to read the S3 backups.
6. Sign in to `https://<domain>/auth/v1/admin` as the admin (password in secrets.env), register
   a passkey, change the password.
7. `AUTH_URL=https://<domain> scripts/healthcheck.sh` from this Mac; schedule it.

`rp_id` = the domain. Changing the domain later invalidates every passkey.

## Routine

- Upgrade Rauthy: read the release notes, run a restore drill, then
  `RAUTHY_IMAGE=ghcr.io/sebadob/rauthy:<new> … scripts/install-host.sh admin@<ip>`.
  Roll back: same command with the old tag (only if the new version did not migrate the database;
  otherwise restore the backup taken before the upgrade).
- Debian security updates install themselves (unattended-upgrades).
- Cloudflare ranges or your IP changed: update the Lightsail port rules, then re-run `install-host.sh`
  with the new `ADMIN_FROM`.

## Users

- Disable someone: admin UI → Users → the user → disable. Their refresh token stops working at
  the next refresh; an access token already issued stays valid until it expires (10 minutes).
  For an immediate cut-off also add the user id to `OIDC_DENIED_SUBJECTS` on leidos-relay.
- Lost passkey: admin UI → the user → delete the passkey, send a password reset / new
  registration link.

## Restore

Backups: daily 02:30 UTC to the S3 bucket, encrypted with `encryption.key_active`; 30 days on S3,
3 days locally.

1. `sudo systemctl stop rauthy`
2. Move `/var/lib/authgate` aside (do not delete it), create an empty one (owner 10001, 0700).
3. `/etc/authgate/secrets.env` must hold the key the backup was made with.
4. Add `HQL_BACKUP_RESTORE=s3:<object name>` to `/etc/authgate/container.env`, start rauthy,
   check `journalctl -u rauthy` for `restore_backup_finish task successful`.
5. Remove the line again, restart.

Drill (local, before every upgrade): `scripts/restore-drill.sh <object name>`.

## Keys

- Token signing keys rotate inside Rauthy (admin UI → Config → JWKS); relays pick up new keys
  from the JWKS URL.
- Encryption key: add a new key to `[encryption] keys`, switch `key_active`, then migrate in the
  admin UI. Keep the old key until every backup made with it has expired.
