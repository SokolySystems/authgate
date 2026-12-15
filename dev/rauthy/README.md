# dev/rauthy

A local [Rauthy](https://github.com/sebadob/rauthy) (0.38.3) for developing
and testing the libraries in this repository: passkey sign-in, OIDC
authorization code + PKCE, EdDSA access tokens.

This is a throwaway instance on your machine. The real identity provider is
deployed from `SokolySystems/infra-auth` (NixOS on AWS); nothing here is
used for it.

## Files

- `config.toml.tmpl` — Rauthy configuration with `@@NAME@@` placeholders
- `bootstrap/clients.json.tmpl` — the app's public client (no secret, PKCE
  S256 only, EdDSA, 10 minute access tokens)
- `scripts/render-config.sh` — fills the templates into a state directory;
  generates the secrets once into `secrets.env` (0600) and reuses them
- `scripts/run-local.sh` — runs the official image in a Lima VM on
  `127.0.0.1:$PORT`
- `scripts/smoke-test.sh` — health, discovery, JWKS and a real token's shape

Nothing rendered is ever committed: the state directory lives outside the
repository.

## Run (macOS, no sudo)

```sh
brew install lima && limactl start default
export AUTHGATE_STATE=~/.local/share/authgate-dev PORT=8091
scripts/run-local.sh
scripts/smoke-test.sh
```

Issuer: `http://localhost:8091/auth/v1/` (the trailing slash is part of the
issuer). Admin UI: `http://localhost:8091/auth/v1/admin`, user
`admin@authgate.test`, password `BOOTSTRAP_ADMIN_PASSWORD` in
`$AUTHGATE_STATE/secrets.env`.

To get tokens without a browser, render with `ALLOW_PASSWORD_GRANT=1` (and,
for a desktop callback, an extra
`REDIRECT_URIS="flightdeck://oauth/callback http://localhost:8765/callback"`).
The password grant exists for this local instance only.

Hiqlite data stays inside the VM (`~/rauthy-data-<name>`), not on the macOS
share.

## Rauthy behaviour the libraries rely on

- discovery `GET /auth/v1/.well-known/openid-configuration`; `jwks_uri` =
  `/auth/v1/oidc/certs`; authorize `/auth/v1/oidc/authorize`, token
  `/auth/v1/oidc/token`, logout `/auth/v1/oidc/logout`
- access token header `alg: EdDSA`, `typ: at+jwt`; `aud` is the client id
  as a single string; `expires_in` 600; a refresh token is returned
- Rauthy refuses unknown or misplaced config keys at start
