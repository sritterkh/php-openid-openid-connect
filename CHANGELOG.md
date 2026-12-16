# Changelog

All notable changes to `sritterkh/openid-connect` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Registration metadata requests sender-constrained tokens (`dpop_bound_access_tokens`,
  `tls_client_certificate_bound_access_tokens`); UserInfo uses the mutual-TLS alias.
- DPoP-bound tokens: UserInfo is requested with the DPoP scheme and proof, ID tokens are validated after DPoP token
  responses.
- Request objects (JAR) for relying parties: `request_object_signing_alg` in registration metadata, the request object
  key in `publicJwks()`; `claims` and `max_age` are typed members of the request object.
- RP-initiated logout, back-channel logout (logout token validation with replay protection), front-channel
  logout, session management (`session_state`, RP iframe), registration metadata, `post_logout_redirect_uris`.
- `AuthenticationRequest::forStepUp()` (RFC 9470) and `withAuthorizationDetails()` (RFC 9396).
- OpenID Connect extension for `sritterkh/oauth-client`: "openid" scope, nonce, `max_age`, `prompt` (including
  `create`), claims parameter, offline access consent handling.
- Complete ID token validation (Core 1.0, section 3.1.3.7): decryption, signature with key rotation, `typ`, `iss`,
  `aud`/`azp`, time claims with clock skew, `nonce`, `auth_time`/`max_age`, required `acr` (incl. EAP ACR values),
  `at_hash`, HMAC-signed tokens with the client secret.
- `RelyingParty` facade with callback handling and ID token checks on refresh (section 12.2).
- `RelyingPartyConfiguration` with builder and array schema, provider metadata validation (Discovery 1.0).
- `SessionBinding` for logout support.
- UserInfo (Core 1.0, section 5.3): JSON, signed and/or encrypted responses, "sub" binding to the ID token, Bearer
  error handling; fetched automatically after login (configurable).
- `Claims` with typed standard claims and safe merging of ID token and UserInfo claims.
- Aggregated and distributed claims (section 5.6.2) of trusted claims providers via `ClaimSourceResolver`.
- Third-party initiated login (section 4) with open redirect protection for `target_link_uri`.
- WebFinger issuer discovery (Discovery 1.0, section 2).
- `RelyingParty::publicJwks()` for registering client keys or serving the client's `jwks_uri`.
- End-to-end tests against the test kit's provider.
- `OpenIdConnectSecurityCheck` and `RelyingParty::assessSecurity()` for OpenID Connect specific findings.

### Changed

- Unsigned ID tokens (`"alg": "none"`) are reported as such instead of as a malformed signature.
