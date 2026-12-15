<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests;

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Grant\AuthorizationCode\InMemoryTransactionStore;
use Sritterkh\OAuthTestKit\Token\TokenFactory;
use Sritterkh\OpenIdConnect\AuthenticationRequestContributor;
use Sritterkh\OpenIdConnect\AuthenticationResult;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfigurationBuilder;
use Sritterkh\OpenIdConnect\Exception\AuthenticationRequirementException;
use Sritterkh\OpenIdConnect\Exception\InvalidIdTokenException;
use Sritterkh\OpenIdConnect\IdTokenResponseValidator;
use Sritterkh\OpenIdConnect\OpenIdConnectExtension;
use Sritterkh\OpenIdConnect\OpenIdConnectState;
use Sritterkh\OpenIdConnect\RelyingParty;
use Sritterkh\OpenIdConnect\Request\AuthenticationRequest;
use Sritterkh\OpenIdConnect\Request\EapAcr;
use Sritterkh\OpenIdConnect\Session\SessionBinding;
use Sritterkh\OpenIdConnect\Tests\Fixtures\TestProvider;

#[CoversClass(RelyingParty::class)]
#[CoversClass(AuthenticationResult::class)]
#[CoversClass(AuthenticationRequestContributor::class)]
#[CoversClass(IdTokenResponseValidator::class)]
#[CoversClass(OpenIdConnectExtension::class)]
#[CoversClass(OpenIdConnectState::class)]
#[CoversClass(SessionBinding::class)]
final class RelyingPartyTest extends TestCase
{
    private TestProvider $provider;

    protected function setUp(): void
    {
        $this->provider = new TestProvider();
    }

    #[Test]
    public function authorizeBuildsAnAuthenticationRequest(): void
    {
        $redirect = $this->provider->relyingParty()->authorize();

        $query = self::query($redirect->url);
        self::assertSame('openid profile email', $query['scope']);
        self::assertSame($redirect->transaction->string(AuthenticationRequestContributor::NONCE), $query['nonce']);
        self::assertSame(43, \strlen($query['nonce']));
        self::assertArrayNotHasKey('prompt', $query);
        self::assertArrayNotHasKey('max_age', $query);
    }

    #[Test]
    public function offlineAccessAddsConsentAndDefaultsApply(): void
    {
        $configuration = TestProvider::configuration(customize: static fn(RelyingPartyConfigurationBuilder $b) => $b->defaultMaxAge(600));
        $redirect = $this->provider->relyingParty($configuration)->authorize(new AuthenticationRequest()->withScopes('offline_access')->withPrompt(\Sritterkh\OpenIdConnect\Request\Prompt::Login));

        $query = self::query($redirect->url);
        self::assertSame('openid offline_access', $query['scope']);
        self::assertSame('login consent', $query['prompt']);
        self::assertSame('600', $query['max_age']);
        self::assertSame(600, $redirect->transaction->integer(AuthenticationRequestContributor::MAX_AGE));
    }

    #[Test]
    public function offlineAccessConsentCanBeDisabled(): void
    {
        $configuration = TestProvider::configuration(customize: static fn(RelyingPartyConfigurationBuilder $b) => $b->offlineAccessRequiresConsent(false));

        $query = self::query($this->provider->relyingParty($configuration)->authorize(new AuthenticationRequest()->withScopes('offline_access'))->url);

        self::assertArrayNotHasKey('prompt', $query);
    }

    #[Test]
    public function registrationRequiresProviderSupport(): void
    {
        self::assertSame('create', self::query($this->provider->relyingParty()->authorize(new AuthenticationRequest()->forRegistration())->url)['prompt']);

        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('prompt=create');

        $this->provider->relyingParty(TestProvider::configuration(['prompt_values_supported' => ['none', 'login']]))->authorize(new AuthenticationRequest()->forRegistration());
    }

    #[Test]
    public function theClaimsParameterRequiresProviderSupport(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('"claims" parameter');

        $this->provider->relyingParty(TestProvider::configuration(['claims_parameter_supported' => null]))->authorize(new AuthenticationRequest()->withRequiredAcr('phr'));
    }

    #[Test]
    public function theCallbackValidatesTheIdToken(): void
    {
        $rp = $this->provider->relyingParty();
        $store = new InMemoryTransactionStore();
        $redirect = $rp->authorize();
        $store->save($redirect->transaction);
        $this->provider->tokenEndpointReturns((string) $redirect->transaction->string(AuthenticationRequestContributor::NONCE), ['sid' => 'session-9']);

        $result = $rp->handleCallback(self::callbackRequest($redirect->transaction), $store);

        self::assertSame('user-123', $result->subject());
        self::assertSame('at-1', $result->tokens->accessToken);
        self::assertSame($redirect->transaction, $result->transaction);
        self::assertSame(['iss' => TestProvider::ISSUER, 'sub' => 'user-123', 'sid' => 'session-9'], $result->sessionBinding()->toArray());
        self::assertEquals($result->sessionBinding(), SessionBinding::fromArray($result->sessionBinding()->toArray()));
        self::assertCount(1, $this->provider->http->requestsTo(TestProvider::ISSUER . '/jwks'));
    }

    #[Test]
    public function aWrongNonceIsRejected(): void
    {
        $rp = $this->provider->relyingParty();
        $transaction = $rp->authorize()->transaction;
        $this->provider->tokenEndpointReturns('another-nonce');

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('"nonce" does not match');

        $rp->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function aTokenResponseWithoutIdTokenIsRejected(): void
    {
        $rp = $this->provider->relyingParty();
        $transaction = $rp->authorize()->transaction;
        $this->provider->http->respond('POST', TestProvider::ISSUER . '/token', 200, ['access_token' => 'at', 'token_type' => 'Bearer']);

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('contains no ID token');

        $rp->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function requiredAcrAndMaxAgeAreEnforced(): void
    {
        $rp = $this->provider->relyingParty();
        $transaction = $rp->authorize(new AuthenticationRequest()->withRequiredAcr(EapAcr::PHISHING_RESISTANT)->withMaxAge(60))->transaction;
        $this->provider->tokenEndpointReturns((string) $transaction->string(AuthenticationRequestContributor::NONCE), ['acr' => 'pwd']);

        self::assertSame('phr', $transaction->string(AuthenticationRequestContributor::REQUIRED_ACR));
        $this->expectException(AuthenticationRequirementException::class);

        $rp->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function aRefreshedIdTokenMustBelongToTheSameAuthentication(): void
    {
        $rp = $this->provider->relyingParty();
        $result = $this->login($rp);
        $now = $this->provider->test->clock->now();

        $this->provider->http->respond('POST', TestProvider::ISSUER . '/token', 200, [
            'access_token' => 'at-2',
            'token_type' => 'Bearer',
            'id_token' => $this->provider->tokens->sign(TokenFactory::idTokenClaims(TestProvider::ISSUER, TestProvider::CLIENT_ID, $now, ['auth_time' => $now->getTimestamp() - 10])),
        ]);
        $refreshed = $rp->refresh($result);
        self::assertSame('at-2', $refreshed->tokens->accessToken);
        self::assertSame('rt-1', $refreshed->tokens->refreshToken);
        self::assertNotSame($result->idToken->raw, $refreshed->idToken->raw);

        $this->provider->http->respond('POST', TestProvider::ISSUER . '/token', 200, [
            'access_token' => 'at-3',
            'token_type' => 'Bearer',
            'id_token' => $this->provider->tokens->sign(TokenFactory::idTokenClaims(TestProvider::ISSUER, TestProvider::CLIENT_ID, $now, ['sub' => 'someone-else'])),
        ]);
        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('"sub" of the refreshed ID token differs');
        $rp->refresh($result);
    }

    #[Test]
    public function aRefreshWithoutIdTokenKeepsTheOriginal(): void
    {
        $rp = $this->provider->relyingParty();
        $result = $this->login($rp);
        $this->provider->http->respond('POST', TestProvider::ISSUER . '/token', 200, ['access_token' => 'at-2', 'token_type' => 'Bearer']);

        $refreshed = $rp->refresh($result);

        self::assertSame($result->idToken, $refreshed->idToken);
        self::assertSame('at-2', $refreshed->tokens->accessToken);
    }

    #[Test]
    public function providersMustMeetTheDiscoveryRequirements(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('lacks the required member "jwks_uri"');

        $this->provider->relyingParty(TestProvider::configuration(['jwks_uri' => null]))->providerMetadata();
    }

    #[Test]
    public function providersMustSignWithAnAcceptedAlgorithm(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('only with algorithms the client does not accept (HS256)');

        $this->provider->relyingParty(TestProvider::configuration(['id_token_signing_alg_values_supported' => ['HS256']]))->providerMetadata();
    }

    #[Test]
    public function aRegisteredAlgorithmRestrictsAcceptedTokens(): void
    {
        $configuration = TestProvider::configuration(customize: static fn(RelyingPartyConfigurationBuilder $b) => $b->idTokenSigningAlgorithm(\Sritterkh\Jose\Algorithm\SignatureAlgorithm::PS256));
        $rp = $this->provider->relyingParty($configuration);
        $transaction = $rp->authorize()->transaction;
        $this->provider->tokenEndpointReturns((string) $transaction->string(AuthenticationRequestContributor::NONCE));

        $this->expectException(InvalidIdTokenException::class);

        $rp->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function theProviderMetadataIsExposed(): void
    {
        self::assertSame(TestProvider::ISSUER . '/userinfo', $this->provider->relyingParty()->providerMetadata()->userInfoEndpoint());
    }

    private function login(RelyingParty $rp): AuthenticationResult
    {
        $transaction = $rp->authorize()->transaction;
        $this->provider->tokenEndpointReturns((string) $transaction->string(AuthenticationRequestContributor::NONCE));

        return $rp->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    private static function callbackRequest(AuthorizationTransaction $transaction): ServerRequest
    {
        $parameters = ['code' => 'the-code', 'state' => $transaction->state];

        return new ServerRequest('GET', TestProvider::REDIRECT_URI . '?' . http_build_query($parameters))->withQueryParams($parameters);
    }

    /**
     * @return array<string, string>
     */
    private static function query(string $url): array
    {
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        /** @var array<string, string> $query */
        return $query;
    }
}
