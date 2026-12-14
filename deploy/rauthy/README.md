# deploy/rauthy

Our [Rauthy](https://github.com/sebadob/rauthy) identity provider (0.38.3, Apache-2.0): passkey
sign-in, OIDC authorization code + PKCE for apps, EdDSA access tokens that API servers verify
offline with `crates/oidc-verifier`.

Status: **local instance only.** The production pieces (TLS proxy, service unit, mail, backups,
restore drill, runbook) are not written yet; they depend on choices still open (auth domain, mail
provider, backup target, host).

## Files

- `config.toml.tmpl` — Rauthy configuration with `@@NAME@@` placeholders
- `bootstrap/clients.json.tmpl` — the app's public client (no secret, PKCE S256 only, EdDSA,
  10 minute access tokens)
- `scripts/render-config.sh` — fills the templates into a state directory; generates the
  secrets once into `secrets.env` (0600) and reuses them
- `scripts/run-local.sh` — runs the official image in a Lima VM on `127.0.0.1:$PORT`
- `scripts/smoke-test.sh` — health, discovery, JWKS and (local only) a real token's shape

Nothing rendered is ever committed: the state directory lives outside the repository.

## Local run (macOS, no sudo)

```sh
brew install lima && limactl start default
export AUTHGATE_STATE=~/.local/share/authgate-dev PORT=8091
scripts/run-local.sh
scripts/smoke-test.sh
```

Issuer: `http://localhost:8091/auth/v1/` (trailing slash is part of the issuer). Admin UI:
`http://localhost:8091/auth/v1/admin`, user `admin@authgate.test`, password
`BOOTSTRAP_ADMIN_PASSWORD` in `$AUTHGATE_STATE/secrets.env`.

To test tokens without a browser, render with `ALLOW_PASSWORD_GRANT=1` (and an extra
`REDIRECT_URIS="flightdeck://oauth/callback http://localhost:8765/callback"` for a desktop
callback). Never enable the password grant on a real deployment.

## Settings that matter

- `rp_id` binds every passkey. Changing it later invalidates all of them: pick the final auth
  domain before real users register.
- Encryption key in `secrets.env` protects data already in the database. Back it up with the
  database; losing it loses the data, rotating it is a Rauthy procedure, not a re-render.
- First admin password: Rauthy reads `BOOTSTRAP_ADMIN_PASSWORD_PLAIN`, only on the first start
  against an empty data directory. Without it Rauthy prints a random one to the log.
- No `smtp_url` until there is a mail provider: 0.38.3 does not start with `smtp_url` set and no
  username.
- Hiqlite data stays inside the VM (`~/rauthy-data-<name>`), not on the macOS share.

## Checked against a running 0.38.3

- health `GET /auth/v1/health`
- discovery `GET /auth/v1/.well-known/openid-configuration`; `jwks_uri` = `/auth/v1/oidc/certs`;
  authorize `/auth/v1/oidc/authorize`, token `/auth/v1/oidc/token`, logout `/auth/v1/oidc/logout`
- access token header `alg: EdDSA`, `typ: at+jwt`; `aud` is the client id as a single string;
  `expires_in` 600; a refresh token is returned
