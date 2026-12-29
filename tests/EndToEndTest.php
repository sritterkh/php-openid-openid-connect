<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests;

use Nyholm\Psr7\ServerRequest;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\ClientAuth\TlsClientAuthentication;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Dpop\Dpop;
use Sritterkh\OAuth\Exception\AccessDeniedException;
use Sritterkh\OAuth\Exception\InvalidGrantException;
use Sritterkh\OAuth\Grant\AuthorizationCode\ArrayTransactionStore;
use Sritterkh\OAuth\Jar\CacheRequestObjectPublisher;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Security\SecurityScorer;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Sritterkh\OAuthTestKit\TestEnvironment;
use Sritterkh\OpenIdConnect\Claims\ClaimSource;
use Sritterkh\OpenIdConnect\Claims\ClaimsRequest;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Sritterkh\OpenIdConnect\Exception\AuthenticationRequirementException;
use Sritterkh\OpenIdConnect\RelyingParty;
use Sritterkh\OpenIdConnect\Request\AuthenticationRequest;
use Sritterkh\OpenIdConnect\Request\EapAcr;

/**
 * Complete flows against the in-process provider of the test kit, including discovery over HTTP.
 */
#[CoversNothing]
final class EndToEndTest extends TestCase
{
    private const REDIRECT_URI = 'https://rp.test/callback';
    private const SECRET = 'an-end-to-end-secret-with-more-than-32-bytes';

    private FakeOpenIdProvider $provider;
    private TestEnvironment $test;

    /** @var array<array-key, mixed> */
    private array $session = [];

    protected function setUp(): void
    {
        $this->provider = new FakeOpenIdProvider();
        $this->provider->addUser('alice', ['name' => 'Alice', 'email' => 'alice@example.org', 'email_verified' => true]);
        $this->test = new TestEnvironment($this->provider, $this->provider->clock);
    }

    #[Test]
    public function aUserLogsInWithAClientSecret(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI]);
        $rp = $this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)));

        $result = $this->login($rp);

        self::assertSame('alice', $result->subject());
        self::assertSame('Alice', $result->claims()->name());
        self::assertTrue($result->claims()->emailVerified());
        self::assertSame(['iss' => 'https://op.test', 'sub' => 'alice', 'sid' => 'sid-alice'], $result->sessionBinding()->toArray());
        self::assertSame(ClientAuthenticationMethod::ClientSecretJwt, $rp->oauth->context->negotiated()->clientAuthenticationMethod, 'the strongest method for the secret is negotiated');
        self::assertTrue($rp->oauth->context->negotiated()->pushedAuthorizationRequests, 'PAR is used because the provider offers it');

        $refreshed = $rp->refresh($result);
        self::assertNotSame($result->tokens->accessToken, $refreshed->tokens->accessToken);
        self::assertTrue($rp->oauth->introspection()->introspect($refreshed->tokens->accessToken)->active);

        $rp->oauth->revocation()->revokeTokenSet($refreshed->tokens);
        $this->expectException(InvalidGrantException::class);
        $rp->refresh($refreshed);
    }

    #[Test]
    public function claimsAreAvailableBySource(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI])
            ->addUserInfoClaims('alice', ['department' => 'sales'])
            ->issueJwtAccessTokens(['alice' => ['realm_access' => ['roles' => ['editor']]]]);
        $rp = RelyingParty::create(RelyingPartyConfiguration::fromArray('website', [
            'issuer' => $this->provider->issuer,
            'client' => ['id' => 'website', 'authentication' => ['method' => 'auto', 'secret' => 'plain:' . self::SECRET]],
            'redirect_uris' => [self::REDIRECT_URI],
            'scopes' => ['profile', 'email'],
            'openid_connect' => ['access_token_claims' => true],
        ]), $this->test->environment);

        $result = $this->login($rp);

        self::assertSame('Alice', $result->claimsFrom(ClaimSource::IdToken)['name'] ?? null);
        self::assertArrayNotHasKey('department', $result->claimsFrom(ClaimSource::IdToken));
        self::assertSame('sales', $result->claimsFrom(ClaimSource::UserInfo)['department'] ?? null);
        self::assertSame(['roles' => ['editor']], $result->claimsFrom(ClaimSource::AccessToken)['realm_access'] ?? null);
        self::assertSame('https://op.test/api', $result->claimsFrom(ClaimSource::AccessToken)['aud'] ?? null);
        self::assertSame('sales', $result->claims()->get('department'), 'the combined claims are unchanged');
        self::assertNull($result->claims()->get('realm_access'), 'access token claims are never combined with user claims');

        $refreshed = $rp->refresh($result);
        self::assertNotSame($result->tokens->accessToken, $refreshed->tokens->accessToken);
        self::assertSame(['roles' => ['editor']], $refreshed->claimsFrom(ClaimSource::AccessToken)['realm_access'] ?? null, 'the claims of the new access token');
    }

    #[Test]
    public function opaqueAccessTokensHaveNoClaims(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI]);
        $rp = RelyingParty::create(RelyingPartyConfiguration::fromArray('website', [
            'issuer' => $this->provider->issuer,
            'client' => ['id' => 'website', 'authentication' => ['method' => 'auto', 'secret' => 'plain:' . self::SECRET]],
            'redirect_uris' => [self::REDIRECT_URI],
            'openid_connect' => ['access_token_claims' => true],
        ]), $this->test->environment);

        $result = $this->login($rp);

        self::assertNull($result->accessTokenClaims);
        self::assertSame([], $result->claimsFrom(ClaimSource::AccessToken));
    }

    #[Test]
    public function accessTokenClaimsAreOnlyReadIfEnabled(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI])->issueJwtAccessTokens();

        $result = $this->login($this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET))));

        self::assertNull($result->accessTokenClaims);
    }

    #[Test]
    public function aUserLogsInWithPrivateKeyJwtAndAPemKey(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        self::assertTrue(openssl_pkey_export($key, $pem));
        self::assertIsString($pem);
        $rp = $this->relyingParty(new AutomaticClientAuthentication(null, KeyReference::inline($pem)), oauth21: true);
        $published = $rp->publicJwks();
        self::assertArrayNotHasKey('d', $published['keys'][0] ?? []);
        $this->provider->registerClient('website', null, [self::REDIRECT_URI], JwkSet::fromArray($published));

        $result = $this->login($rp);

        self::assertSame('alice', $result->subject());
        self::assertSame(ClientAuthenticationMethod::PrivateKeyJwt, $rp->oauth->context->negotiated()->clientAuthenticationMethod);
        self::assertTrue($rp->oauth->context->negotiated()->issuerParameterRequired);

        $report = new SecurityScorer()->assessClient($rp->oauth->context);
        self::assertSame('A', $report->grade(), implode("\n", array_map(static fn($f): string => $f->id, $report->issues())));
    }

    #[Test]
    public function providersRequiringParAndProvidersWithoutParAreBothSupported(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI])->requirePushedAuthorizationRequests();
        $rp = $this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)));
        self::assertSame('alice', $this->login($rp)->subject());

        $this->provider->requirePushedAuthorizationRequests(false)->withMetadata(['pushed_authorization_request_endpoint' => null]);
        $this->test->cache->clear();
        $withoutPar = $this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)));
        self::assertSame('alice', $this->login($withoutPar)->subject());
        self::assertFalse($withoutPar->oauth->context->negotiated()->pushedAuthorizationRequests);
    }

    #[Test]
    public function aDeclinedLoginIsReported(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI]);
        $rp = $this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)));
        $redirect = $rp->authorize();
        new ArrayTransactionStore($this->session)->save($redirect->transaction);

        $this->expectException(AccessDeniedException::class);

        $rp->handleCallback(self::request($this->provider->deny($redirect->url)), new ArrayTransactionStore($this->session));
    }

    #[Test]
    public function requiredAuthenticationStrengthIsEnforced(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI]);
        $rp = $this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)));

        $this->provider->achieveAcr(EapAcr::PHISHING_RESISTANT_HARDWARE);
        self::assertSame('phrh', $this->login($rp, new AuthenticationRequest()->withRequiredAcr(EapAcr::PHISHING_RESISTANT))->idToken->acr());

        $this->provider->achieveAcr('pwd');
        $this->expectException(AuthenticationRequirementException::class);
        $this->login($rp, new AuthenticationRequest()->withRequiredAcr(EapAcr::PHISHING_RESISTANT));
    }

    #[Test]
    public function aReplayedCallbackIsRejected(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI]);
        $rp = $this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)));
        $redirect = $rp->authorize();
        new ArrayTransactionStore($this->session)->save($redirect->transaction);
        $callback = self::request($this->provider->authorize($redirect->url));
        $rp->handleCallback($callback, new ArrayTransactionStore($this->session));

        $this->expectException(\Sritterkh\OAuth\Exception\TransactionException::class);

        $rp->handleCallback($callback, new ArrayTransactionStore($this->session));
    }

    /**
     * RFC 9101 against the provider: by value, by reference and pushed (PAR), with a provider requiring signed
     * request objects.
     */
    #[Test]
    public function requestObjectsAreAcceptedByTheProvider(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        self::assertTrue(openssl_pkey_export($key, $pem));
        self::assertIsString($pem);
        $authentication = new AutomaticClientAuthentication(null, KeyReference::inline($pem));
        $publisher = new CacheRequestObjectPublisher($this->test->cache, 'https://rp.test/request-objects/', $this->provider->clock);
        $this->provider->requireSignedRequestObjects()->fetchRequestObjectsWith(
            static fn(string $uri): ?string => $publisher->find(substr($uri, \strlen('https://rp.test/request-objects/'))),
        );

        $pushed = $this->relyingParty($authentication, jar: Jar::byValue());
        $this->provider->registerClient('website', null, [self::REDIRECT_URI], JwkSet::fromArray($pushed->publicJwks()));
        self::assertSame('alice', $this->login($pushed, new AuthenticationRequest()->withClaims(ClaimsRequest::create()->withUserInfoClaim('email', essential: true)))->subject());
        self::assertSame(['userinfo' => ['email' => ['essential' => true]]], $this->provider->requestObjects[0]['claims']['claims'] ?? null);

        $this->provider->withMetadata(['pushed_authorization_request_endpoint' => null]);
        $this->test->cache->clear();
        self::assertSame('alice', $this->login($this->relyingParty($authentication, jar: Jar::byValue()))->subject());
        self::assertSame('alice', $this->login($this->relyingParty($authentication, jar: Jar::byReference($publisher)))->subject());
        self::assertCount(3, $this->provider->requestObjects);

        $this->test->cache->clear();
        $this->expectException(\Sritterkh\OAuth\Exception\ProviderIncompatibleException::class);
        $this->relyingParty($authentication)->authorize();
    }

    /**
     * RFC 9449 against the provider: code bound with dpop_jkt (via PAR), DPoP-bound tokens, UserInfo with the DPoP
     * scheme, refresh with the same key and the nonce handshake at token and UserInfo endpoint.
     */
    #[Test]
    public function tokensAreBoundWithDpop(): void
    {
        $this->provider->registerClient('website', self::SECRET, [self::REDIRECT_URI])->requireDpopNonce('nonce-1');
        $rp = $this->relyingParty(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)), extension: Dpop::create());

        $result = $this->login($rp);

        self::assertTrue($result->tokens->isDpop());
        self::assertNotNull($result->tokens->proofKey);
        self::assertSame('Alice', $result->userInfo?->claims['name'] ?? null, 'UserInfo was fetched with the DPoP-bound token');
        $userInfoProof = array_values(array_filter($this->provider->dpopProofs, static fn(array $claims): bool => ($claims['htm'] ?? null) === 'GET'));
        self::assertSame('nonce-1', end($userInfoProof)['nonce'] ?? null);

        $refreshed = $rp->refresh($result);
        self::assertTrue($refreshed->tokens->isDpop());
        self::assertSame($result->tokens->proofKey->thumbprint(), $refreshed->tokens->proofKey?->thumbprint());

        // A stolen token without its key is useless.
        $stolen = new \Sritterkh\OAuth\Token\TokenSet($refreshed->tokens->accessToken, 'Bearer');
        $request = $this->test->environment->requestFactory->createRequest('GET', $this->provider->issuer . '/userinfo');
        self::assertSame(401, $rp->oauth->resources()->send($request, $stolen)->getStatusCode());
        self::assertSame(200, $rp->oauth->resources()->send($request, $refreshed->tokens)->getStatusCode());
    }

    /**
     * RFC 8705 against the provider: certificate authentication at the mTLS aliases (PAR and token endpoint) and
     * certificate-bound access tokens at the UserInfo endpoint.
     */
    #[Test]
    public function mutualTlsAuthenticatesAndBindsTokens(): void
    {
        $this->provider->registerClient('website', null, [self::REDIRECT_URI])->registerClientCertificate('website', 'certificate-thumbprint');
        $builder = RelyingPartyConfiguration::builder('website')
            ->issuer($this->provider->issuer)
            ->clientId('website')
            ->clientAuthentication(new TlsClientAuthentication())
            ->redirectUri(self::REDIRECT_URI)
            ->scopes('profile')
            ->enable(Mtls::withClient($this->provider->withClientCertificate('certificate-thumbprint')));
        $rp = RelyingParty::create($builder->build(), $this->test->environment);

        $result = $this->login($rp);

        self::assertSame('Alice', $result->userInfo?->claims['name'] ?? null);
        self::assertSame($this->provider->issuer . '/mtls/userinfo', $rp->providerMetadata()->userInfoEndpoint());
        $paths = array_map(static fn($request): string => $request->getUri()->getPath(), $this->provider->requests);
        self::assertContains('/mtls/par', $paths);
        self::assertContains('/mtls/token', $paths);

        // Without the certificate, the token is useless.
        $request = $this->test->environment->requestFactory->createRequest('GET', $this->provider->issuer . '/mtls/userinfo');
        $otherClient = $this->provider->withClientCertificate('another-certificate');
        self::assertSame(401, $otherClient->sendRequest(new \Sritterkh\OAuth\Bearer\BearerTokenUsage()->authorize($request, $result->tokens))->getStatusCode());
    }

    /**
     * FAPI 2.0 Security Profile with everything a high-security client combines: private_key_jwt, PAR with a
     * signed request object, DPoP-bound tokens and only PS256/ES256/EdDSA.
     */
    #[Test]
    public function aFapi2ClientLogsIn(): void
    {
        $key = new \Sritterkh\Jose\WebToken\WebTokenKeyGenerator()->generateSigningKey(\Sritterkh\Jose\Algorithm\SignatureAlgorithm::ES256, 'fapi');
        $this->provider->registerClient('website', null, [self::REDIRECT_URI], new JwkSet($key)->toPublic())->requirePushedAuthorizationRequests();
        $configuration = RelyingPartyConfiguration::builder('website')
            ->issuer($this->provider->issuer)
            ->clientId('website')
            ->clientAuthentication(new \Sritterkh\OAuth\ClientAuth\PrivateKeyJwt(KeyReference::inline((string) json_encode($key->toArray()))))
            ->redirectUri(self::REDIRECT_URI)
            ->scopes('profile')
            ->profile(Profiles::fapi2Security())
            ->enable(Dpop::create(), Jar::byValue())
            ->build();
        $rp = RelyingParty::create($configuration, $this->test->environment);

        $result = $this->login($rp);

        self::assertSame('alice', $result->subject());
        self::assertTrue($result->tokens->isDpop());
        self::assertSame('ES256', $this->provider->requestObjects[0]['header']['alg'] ?? null);
        self::assertArrayHasKey('dpop_jkt', $this->provider->requestObjects[0]['claims']);
        $report = $rp->assessSecurity();
        self::assertSame('A', $report->grade(), implode("\n", array_map(static fn($f): string => $f->id, $report->issues())));
    }

    private function relyingParty(AutomaticClientAuthentication $authentication, bool $oauth21 = false, ?Jar $jar = null, ?\Sritterkh\OAuth\Extension\Extension $extension = null): RelyingParty
    {
        $builder = RelyingPartyConfiguration::builder('website')
            ->issuer($this->provider->issuer)
            ->clientId('website')
            ->clientAuthentication($authentication)
            ->redirectUri(self::REDIRECT_URI)
            ->scopes('profile', 'email');
        if ($jar !== null) {
            $builder->enable($jar);
        }
        if ($extension !== null) {
            $builder->enable($extension);
        }
        if ($oauth21) {
            $builder->profile(Profiles::oauth21())->setting(\Sritterkh\OAuth\Profile\Setting::TokenSigningAlgorithms, ['ES256', 'PS256', 'EdDSA']);
        }

        return RelyingParty::create($builder->build(), $this->test->environment);
    }

    private function login(RelyingParty $rp, AuthenticationRequest $request = new AuthenticationRequest()): \Sritterkh\OpenIdConnect\AuthenticationResult
    {
        $redirect = $rp->authorize($request);
        new ArrayTransactionStore($this->session)->save($redirect->transaction);

        return $rp->handleCallback(self::request($this->provider->authorize($redirect->url)), new ArrayTransactionStore($this->session));
    }

    private static function request(string $url): ServerRequest
    {
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        return new ServerRequest('GET', $url)->withQueryParams($query);
    }
}
