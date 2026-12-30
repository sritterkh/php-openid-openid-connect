# sritterkh/openid-connect

The OpenID Connect relying party for PHP: login with any OpenID Provider, complete ID token validation, UserInfo,
claims and every logout specification, tested against the OpenID Foundation conformance suite.

[![CI](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/sritterkh/php-openid/graph/badge.svg?flag=openid-connect)](https://codecov.io/gh/sritterkh/php-openid?flags[0]=openid-connect)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](https://github.com/sritterkh/php-openid/blob/main/phpstan.neon.dist)
[![Packagist Version](https://img.shields.io/packagist/v/sritterkh/openid-connect.svg)](https://packagist.org/packages/sritterkh/openid-connect)
[![Downloads](https://img.shields.io/packagist/dt/sritterkh/openid-connect.svg)](https://packagist.org/packages/sritterkh/openid-connect)
[![PHP](https://img.shields.io/packagist/dependency-v/sritterkh/openid-connect/php.svg)](https://packagist.org/packages/sritterkh/openid-connect)
[![License](https://img.shields.io/packagist/l/sritterkh/openid-connect.svg)](LICENSE)

Part of [php-openid](https://github.com/sritterkh/php-openid). It is built on
[`sritterkh/oauth-client`](https://github.com/sritterkh/php-openid-oauth-client), so the OAuth features, security
profiles, negotiation and the security scorer all work here too. Routing, sessions and user management come from your
framework.

> [!NOTE]
> This is a read-only split of the php-openid monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-openid).

## Features

| Specification | Support |
|---|---|
| OpenID Connect Core 1.0 | Authorization code flow, complete ID token validation, UserInfo (JSON, signed, encrypted), claims parameter, aggregated and distributed claims, third-party initiated login, encrypted ID tokens, HMAC-signed ID tokens, refresh token rules (12.2) |
| OpenID Connect Discovery 1.0 | Provider metadata validation, WebFinger issuer discovery |
| Initiating User Registration via OpenID Connect | `prompt=create` with provider support check |
| EAP ACR Values | `phr`/`phrh`, required authentication strength |
| OpenID Connect RP-Initiated Logout 1.0 | End session redirect with `id_token_hint`, registered `post_logout_redirect_uris`, state check |
| OpenID Connect Back-Channel Logout 1.0 | Complete logout token validation, `jti` replay protection, session matching |
| OpenID Connect Front-Channel Logout 1.0 | `iss`/`sid` validation, response headers |
| OpenID Connect Session Management 1.0 | `session_state`, RP iframe for `check_session_iframe` |
| OpenID Connect Dynamic Client Registration 1.0 | Registration metadata derived from the configuration (with `sritterkh/oauth-client`'s RFC 7591 client) |

## Installation

```bash
composer require sritterkh/openid-connect sritterkh/jose-web-token
```

The library talks to the provider through PSR interfaces, so you also need a PSR-18 HTTP client, PSR-17 factories and
a PSR-16 cache, for example `symfony/http-client`, `nyholm/psr7` and `symfony/cache` (or Guzzle, or what your
framework provides). The [installation guide](https://sritterkh.github.io/php-openid/installation/) explains each
service and shows complete setups; [getting started](https://sritterkh.github.io/php-openid/getting-started/) builds a
working login in two files.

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

The client always adds `openid` and a fresh `nonce`. If `offline_access` is requested, it also adds `prompt=consent`
as Core, section 11 requires. Providers that don't need it: `offlineAccessRequiresConsent(false)`.

## ID token validation

ID tokens are checked as Core 1.0, section 3.1.3.7 and RFC 8725 specify:

- decryption if configured (unencrypted tokens are then rejected); without decryption, encrypted tokens are rejected
- signature with the provider's keys (automatic refresh on key rotation), allowed algorithms from profiles, provider
  metadata and an optionally registered algorithm; HMAC only with a client secret and only if profiles allow it
- `typ` absent or `JWT` (no logout tokens, access tokens or DPoP proofs passed off as ID tokens)
- `iss`, `sub`, `aud` (no untrusted additional audiences), `azp`, `exp`, `iat`, `nbf` with clock skew
- `nonce`, `auth_time` with `max_age`, required `acr`, `at_hash`, `amr`
- after a refresh: same `iss`, `sub`, `aud`, `azp`, `auth_time` and `nonce` as the original token

Failures raise `InvalidIdTokenException`; unmet acr or max_age requirements raise
`AuthenticationRequirementException` (user-facing: ask the user to sign in again).

## Configuration from arrays

The schema of [`sritterkh/oauth-client`](https://github.com/sritterkh/php-openid-oauth-client#configuration-from-arrays) plus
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
        'access_token_claims' => false,                 // read claims of JWT access tokens
    ],
]);
```

## UserInfo and claims

UserInfo is fetched after login (disable with `fetch_userinfo`), or explicitly with `$rp->userInfo($tokens, $idToken)`.
Signed and encrypted responses are verified, and `sub` has to match the one in the ID token. `Claims` has typed
accessors for all standard claims. UserInfo never overrides protocol claims or `sub`.

Claims are also available by source: `$result->claimsFrom(ClaimSource::IdToken)`, `ClaimSource::UserInfo` and
`ClaimSource::AccessToken`. Some providers put roles or groups only into the access token (Keycloak's
`realm_access.roles`, Entra ID's `roles`). With `access_token_claims`, access tokens issued as JWT (RFC 9068) are read
after login and refresh. The token must be signed with an asymmetric algorithm by a key of the provider, and `iss`,
`exp`, `nbf` and `typ` (`at+jwt` or `JWT`) are checked. The audience isn't, since it names the resource server. Opaque,
encrypted or invalid access tokens yield no claims, and the reason goes to the log. Access token claims never end up in
`claims()`.

Aggregated and distributed claims from external claims providers are only resolved for providers you trust:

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

## Logout

```php
// RP-initiated logout: end the local session first
$redirect = $rp->logout()->start(new LogoutRequest(idTokenHint: $idToken, postLogoutRedirectUri: 'https://www.example.com/'));
$_SESSION['logout_state'] = $redirect->state;        // check with $rp->logout()->verifyReturn($request, $state)
header('Location: ' . $redirect->url);

// Back-channel logout endpoint (POST)
try {
    $token = $rp->backChannelLogout()->handle($psr7ServerRequest);
    // end every local session whose stored SessionBinding matches: $token->matches($binding)
    http_response_code(200);
} catch (InvalidLogoutTokenException) {
    http_response_code(400);
}

// Front-channel logout endpoint (GET, rendered in an iframe by the provider)
['sessionId' => $sid] = $rp->frontChannelLogout()->handle($psr7ServerRequest);
```

Store `$result->sessionBinding()->toArray()` with the local session at login to find it again.

## Dynamic client registration

```php
$metadata = RegistrationMetadata::fromConfiguration($configuration, $rp->publicJwks(), ['client_name' => 'Website']);
$registered = ClientRegistration::forIssuer('https://id.example.com', $environment)->register($metadata, $initialAccessToken);
// $registered->clientId, $registered->clientSecret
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

[`sritterkh/oauth-test-kit`](https://github.com/sritterkh/php-openid-oauth-test-kit) has an in-process OpenID Provider,
so end-to-end tests of whole login flows run without network access.

## License

MIT, see [LICENSE](LICENSE).
