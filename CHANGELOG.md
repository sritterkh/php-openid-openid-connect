# Changelog

All notable changes to `authwerk/openid-connect` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- OpenID Connect extension for `authwerk/oauth-client`: "openid" scope, nonce, `max_age`, `prompt` (including
  `create`), claims parameter, offline access consent handling.
- Complete ID token validation (Core 1.0, section 3.1.3.7): decryption, signature with key rotation, `typ`, `iss`,
  `aud`/`azp`, time claims with clock skew, `nonce`, `auth_time`/`max_age`, required `acr` (incl. EAP ACR values),
  `at_hash`, HMAC-signed tokens with the client secret.
- `RelyingParty` facade with callback handling and ID token checks on refresh (section 12.2).
- `RelyingPartyConfiguration` with builder and array schema, provider metadata validation (Discovery 1.0).
- `SessionBinding` for logout support.
