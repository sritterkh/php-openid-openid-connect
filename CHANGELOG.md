# Changelog

All notable changes to `sritterkh/openid-connect` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-30

Released because `sritterkh/oauth-client` 1.3.0 is required: a `client.authentication` with a `secret` or a `key` but
without `method` uses `auto` instead of `none`.

## [1.1.0] - 2026-12-29

### Added

- Claims by source: `AuthenticationResult::claimsFrom(ClaimSource)` for ID token, UserInfo and access token.
- Option `access_token_claims` (builder: `accessTokenClaims()`): claims of access tokens issued as JWT (RFC 9068),
  read after login and refresh with signature, issuer, expiry and type checks; `InvalidAccessTokenException`.

## [1.0.0] - 2026-12-28

First stable release.

### Added

- `RelyingParty` facade with callback handling; `RelyingPartyConfiguration` with builder and array schema.
- OpenID Connect extension for `sritterkh/oauth-client`: `openid` scope, nonce, `max_age`, `prompt` (including
  `create`), claims parameter, offline access consent, step-up (RFC 9470) and authorization details (RFC 9396).
- Complete ID token validation (Core 1.0, section 3.1.3.7): decryption, signature with key rotation, `typ`, `iss`,
  `aud`/`azp`, time claims, `nonce`, `auth_time`/`max_age`, required `acr` (including EAP ACR values), `at_hash`;
  ID token checks on refresh.
- Provider metadata validation (Discovery 1.0) and WebFinger issuer discovery.
- UserInfo: JSON, signed and/or encrypted responses, `sub` binding, bearer or DPoP-bound tokens.
- `Claims` with typed standard claims, safe merging of ID token and UserInfo claims, aggregated and distributed claims.
- Third-party initiated login with open redirect protection.
- Logout: RP-initiated, back-channel (logout tokens with replay protection) and front-channel logout, session
  management; `SessionBinding`.
- Dynamic registration metadata, request objects (`request_object_signing_alg`), sender-constrained tokens.
- `RelyingParty::publicJwks()` and `RelyingParty::assessSecurity()` with OpenID Connect specific findings.

[1.0.0]: https://github.com/sritterkh/php-openid/releases/tag/v1.0.0
