# authgate

Sign-in for our apps, kept separate from any one product.

- `crates/oidc-verifier` — Rust: verifies OIDC access tokens offline against the issuer's JWKS
  (EdDSA / RS256, `iss`, `aud`, `exp`, `nbf`, subject deny list). Used by API servers such as
  `leidos-relay`.
- `swift/AuthgateKit` — Swift package for iOS/macOS apps: authorization code + PKCE S256,
  refresh token in the Keychain (this device only), one refresh at a time, and the
  `ASWebAuthenticationSession` browser step (passkey at the identity provider).
- `deploy/rauthy` — our Rauthy identity provider: templates and a local run in a Lima VM
  (production pieces to come).

Design: pilot `.gid/docs/design-auth-rauthy.md` (local).
