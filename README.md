# sritterkh/openid-connect

**A complete, secure-by-default OpenID Connect relying party for PHP — framework-agnostic and profile-driven.**

[![CI](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/sritterkh/php-oauth-oidc/graph/badge.svg?flag=openid-connect)](https://codecov.io/gh/sritterkh/php-oauth-oidc?flags[0]=openid-connect)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](https://github.com/sritterkh/php-oauth-oidc/blob/main/phpstan.neon.dist)
[![Packagist Version](https://img.shields.io/packagist/v/sritterkh/openid-connect.svg)](https://packagist.org/packages/sritterkh/openid-connect)
[![Downloads](https://img.shields.io/packagist/dt/sritterkh/openid-connect.svg)](https://packagist.org/packages/sritterkh/openid-connect)
[![PHP](https://img.shields.io/packagist/dependency-v/sritterkh/openid-connect/php.svg)](https://packagist.org/packages/sritterkh/openid-connect)
[![License](https://img.shields.io/packagist/l/sritterkh/openid-connect.svg)](LICENSE)

Part of [php-oauth-oidc](https://github.com/sritterkh/php-oauth-oidc). Builds on
[`sritterkh/oauth-client`](https://github.com/sritterkh/php-oauth-client): all OAuth features, security profiles,
negotiation and the security scorer apply. Your framework provides routing, sessions and user management.

> [!NOTE]
> This is a read-only split of the php-oauth-oidc monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-oauth-oidc).

## Features

| Specification | Support |
|---|---|
| OpenID Connect Core 1.0 | Authorization code flow, complete ID token validation, UserInfo (JSON, signed, encrypted), claims parameter, aggregated and distributed claims, third-party initiated login, encrypted ID tokens, HMAC-signed ID tokens, refresh token rules (12.2) |
| OpenID Connect Discovery 1.0 | Provider metadata validation, WebFinger issuer discovery |
| Initiating User Registration via OpenID Connect | `prompt=create` with provider support check |
| EAP ACR Values | `phr`/`phrh`, required authentication strength |

RP-initiated, front-channel and back-channel logout, session management and dynamic registration follow in milestone M5.

## Installation

```bash
composer require sritterkh/openid-connect sritterkh/jose-web-token
```

## Quick start

```php
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Grant\AuthorizationCode\ArrayTransactionStore;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Sritterkh\OpenIdConnect\RelyingParty;

$configuration = RelyingPartyConfiguration::builder('website')
    ->issuer('https://id.example.com/realms/main')
    ->clientId('website')
    ->clientAuthentication(new AutomaticClientAuthentication(secret: SecretReference::environment('OIDC_CLIENT_SECRET')))
    ->redirectUri('https://www.example.com/auth/callback')
    ->scopes('profile', 'email')
    ->build();

$rp = RelyingParty::create($configuration, $environment); // Environment: see sritterkh/oauth-client

// Login route
$redirect = $rp->authorize();
new ArrayTransactionStore($_SESSION)->save($redirect->transaction);
header('Location: ' . $redirect->url);

// Callback route
$result = $rp->handleCallback($psr7ServerRequest, new ArrayTransactionStore($_SESSION));
$result->subject();                  // stable user identifier, together with the issuer
$result->claims()->email();          // ID token and UserInfo claims combined
$result->claims()->emailVerified();
$result->sessionBinding()->toArray(); // store with the session for logout support
$result->tokens;                     // TokenSet for API calls and refresh

// Later
$result = $rp->refresh($result);
```

## Authentication requests

```php
use Sritterkh\OpenIdConnect\Request\{AuthenticationRequest, EapAcr, Prompt};

$rp->authorize(new AuthenticationRequest()
    ->withPrompt(Prompt::Login)
    ->withMaxAge(300)                                  // auth_time is then required and checked
    ->withRequiredAcr(EapAcr::PHISHING_RESISTANT)      // login fails unless achieved ("phrh" satisfies "phr")
    ->withLoginHint('alice@example.org')
    ->withUiLocales('de-DE'));

$rp->authorize(new AuthenticationRequest()->forRegistration()); // prompt=create
```

`openid` and a fresh `nonce` are always added. With `offline_access`, `prompt=consent` is added as required by Core,
section 11 (disable with `offlineAccessRequiresConsent(false)` if your provider does not need it).

## ID token validation

Every ID token is checked as specified in Core 1.0, section 3.1.3.7 and RFC 8725:

- decryption if configured (unencrypted tokens are then rejected) — and rejection of encrypted tokens otherwise
- signature with the provider's keys (automatic refresh on key rotation), allowed algorithms from profiles, provider
  metadata and an optionally registered algorithm; HMAC only with a client secret and only if profiles allow it
- `typ` absent or `JWT` (no logout tokens, access tokens or DPoP proofs passed off as ID tokens)
- `iss`, `sub`, `aud` (no untrusted additional audiences), `azp`, `exp`, `iat`, `nbf` with clock skew
- `nonce`, `auth_time` with `max_age`, required `acr`, `at_hash`, `amr`
- after a refresh: same `iss`, `sub`, `aud`, `azp`, `auth_time` and `nonce` as the original token

Failures raise `InvalidIdTokenException`; unmet acr or max_age requirements raise
`AuthenticationRequirementException` (user-facing: ask the user to sign in again).

## Configuration from arrays

The schema of [`sritterkh/oauth-client`](https://github.com/sritterkh/php-oauth-client#configuration-from-arrays) plus
`openid_connect`; `discovery` defaults to `openid` and `openid` is added to the scopes.

```php
$configuration = RelyingPartyConfiguration::fromArray('website', [
    'issuer' => 'https://id.example.com/realms/main',
    'client' => ['id' => 'website', 'authentication' => ['method' => 'auto', 'secret' => 'env://OIDC_CLIENT_SECRET']],
    'redirect_uris' => ['https://www.example.com/auth/callback'],
    'scopes' => ['profile', 'email'],
    'profiles' => ['oauth21'],
    'openid_connect' => [
        'trusted_audiences' => [],
        'require_auth_time' => false,
        'default_max_age' => null,
        'id_token_signing_algorithm' => 'PS256',          // the registered algorithm, optional
        'id_token_decryption' => ['key' => 'file:///etc/oauth/enc.pem'], // optional
        'offline_access_requires_consent' => true,
        'fetch_userinfo' => true,
    ],
]);
```

## UserInfo and claims

UserInfo is fetched after login (disable with `fetch_userinfo`), or explicitly with `$rp->userInfo($tokens, $idToken)`.
Signed and encrypted responses are verified; the `sub` must equal the ID token's. `Claims` offers typed accessors for
all standard claims; UserInfo never overrides protocol claims or `sub`.

Aggregated and distributed claims of external claims providers are resolved only for providers you trust:

```php
$rp = $rp->withClaimSourceResolver(new class implements ClaimSourceResolver {
    public function keysFor(string $issuer): ?KeySetProvider
    {
        return $issuer === 'https://bank.example' ? new RemoteKeySetProvider('https://bank.example/jwks', $environment) : null;
    }
});
```

## Third-party initiated login and WebFinger

```php
// Route registered as initiate_login_uri
$login = $rp->initiateLogin($psr7ServerRequest); // validates iss and target_link_uri (open redirect protection)
$redirect = $rp->authorize($login->authenticationRequest());

// Issuer discovery from user input
$issuer = new WebFinger($environment)->discoverIssuer('alice@example.com');
```

## Security assessment and client keys

```php
$report = $rp->assessSecurity();   // OAuth and OpenID Connect findings, grade A–F
$rp->publicJwks();                 // public client keys for registration or the client's jwks_uri
```

> [!TIP]
> Provider metadata lists the authentication methods a provider supports in general. If a client is registered for
> one specific method (e.g. `client_secret_basic` only), configure that method explicitly instead of `auto`.

## Testing your integration

[`sritterkh/oauth-test-kit`](https://github.com/sritterkh/php-oauth-test-kit) contains an in-process OpenID Provider for end-to-end tests
of complete login flows without network access.

## License

MIT, see [LICENSE](LICENSE).
