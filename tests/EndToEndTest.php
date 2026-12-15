<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect\Tests;

use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\OAuth\ClientAuth\AutomaticClientAuthentication;
use Authwerk\OAuth\ClientAuth\ClientAuthenticationMethod;
use Authwerk\OAuth\Credential\KeyReference;
use Authwerk\OAuth\Credential\SecretReference;
use Authwerk\OAuth\Exception\AccessDeniedException;
use Authwerk\OAuth\Exception\InvalidGrantException;
use Authwerk\OAuth\Grant\AuthorizationCode\ArrayTransactionStore;
use Authwerk\OAuth\Profile\Profiles;
use Authwerk\OAuth\Security\SecurityScorer;
use Authwerk\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Authwerk\OpenIdConnect\Exception\AuthenticationRequirementException;
use Authwerk\OpenIdConnect\RelyingParty;
use Authwerk\OpenIdConnect\Request\AuthenticationRequest;
use Authwerk\OpenIdConnect\Request\EapAcr;
use Authwerk\TestKit\Provider\FakeOpenIdProvider;
use Authwerk\TestKit\TestEnvironment;
use Nyholm\Psr7\ServerRequest;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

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

        $this->expectException(\Authwerk\OAuth\Exception\TransactionException::class);

        $rp->handleCallback($callback, new ArrayTransactionStore($this->session));
    }

    private function relyingParty(AutomaticClientAuthentication $authentication, bool $oauth21 = false): RelyingParty
    {
        $builder = RelyingPartyConfiguration::builder('website')
            ->issuer($this->provider->issuer)
            ->clientId('website')
            ->clientAuthentication($authentication)
            ->redirectUri(self::REDIRECT_URI)
            ->scopes('profile', 'email');
        if ($oauth21) {
            $builder->profile(Profiles::oauth21())->setting(\Authwerk\OAuth\Profile\Setting::TokenSigningAlgorithms, ['ES256', 'PS256', 'EdDSA']);
        }

        return RelyingParty::create($builder->build(), $this->test->environment);
    }

    private function login(RelyingParty $rp, AuthenticationRequest $request = new AuthenticationRequest()): \Authwerk\OpenIdConnect\AuthenticationResult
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
