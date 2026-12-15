<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Logout;

use InvalidArgumentException;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Grant\AuthorizationCode\ArrayTransactionStore;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Sritterkh\OAuthTestKit\TestEnvironment;
use Sritterkh\OpenIdConnect\AuthenticationResult;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Sritterkh\OpenIdConnect\Exception\InvalidLogoutTokenException;
use Sritterkh\OpenIdConnect\Logout\BackChannelLogout;
use Sritterkh\OpenIdConnect\Logout\FrontChannelLogout;
use Sritterkh\OpenIdConnect\Logout\LogoutRedirect;
use Sritterkh\OpenIdConnect\Logout\LogoutRequest;
use Sritterkh\OpenIdConnect\Logout\LogoutToken;
use Sritterkh\OpenIdConnect\Logout\RpInitiatedLogout;
use Sritterkh\OpenIdConnect\RelyingParty;
use Sritterkh\OpenIdConnect\Session\SessionBinding;
use Sritterkh\OpenIdConnect\Session\SessionManagement;

#[CoversClass(RpInitiatedLogout::class)]
#[CoversClass(LogoutRequest::class)]
#[CoversClass(LogoutRedirect::class)]
#[CoversClass(BackChannelLogout::class)]
#[CoversClass(LogoutToken::class)]
#[CoversClass(FrontChannelLogout::class)]
#[CoversClass(SessionManagement::class)]
#[CoversClass(InvalidLogoutTokenException::class)]
final class LogoutTest extends TestCase
{
    private const REDIRECT_URI = 'https://rp.test/callback';
    private const POST_LOGOUT = 'https://rp.test/logged-out';
    private const SECRET = 'a-logout-test-secret-with-more-than-32-bytes';

    private FakeOpenIdProvider $provider;
    private TestEnvironment $test;
    private RelyingParty $rp;

    protected function setUp(): void
    {
        $this->provider = new FakeOpenIdProvider()
            ->registerClient('website', self::SECRET, [self::REDIRECT_URI])
            ->allowPostLogoutRedirect('website', self::POST_LOGOUT)
            ->addUser('alice', ['email' => 'alice@example.org']);
        $this->test = new TestEnvironment($this->provider, $this->provider->clock);
        $this->rp = RelyingParty::create(
            RelyingPartyConfiguration::builder('website')
                ->issuer('https://op.test')
                ->clientId('website')
                ->clientAuthentication(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET)))
                ->redirectUri(self::REDIRECT_URI)
                ->postLogoutRedirectUri(self::POST_LOGOUT)
                ->build(),
            $this->test->environment,
        );
    }

    #[Test]
    public function rpInitiatedLogoutRedirectsToTheProviderAndBackWithState(): void
    {
        $result = $this->login();
        self::assertTrue($this->rp->logout()->isSupported());

        $redirect = $this->rp->logout()->start(new LogoutRequest($result->idToken->raw, self::POST_LOGOUT, 'alice@example.org', ['de']));
        self::assertNotNull($redirect->state);
        self::assertStringStartsWith('https://op.test/logout?client_id=website&post_logout_redirect_uri=', $redirect->url);

        $return = $this->provider->endSession($redirect->url);
        self::assertNotNull($return);
        self::assertSame('de', $this->provider->endSessionRequests[0]['ui_locales']);
        self::assertSame('alice@example.org', $this->provider->endSessionRequests[0]['logout_hint']);
        parse_str((string) parse_url($return, \PHP_URL_QUERY), $query);
        $this->rp->logout()->verifyReturn(new ServerRequest('GET', $return)->withQueryParams($query), $redirect->state);

        $this->expectException(TransactionException::class);
        $this->rp->logout()->verifyReturn(['state' => 'forged'], $redirect->state);
    }

    #[Test]
    public function logoutWithoutReturnNeedsNoState(): void
    {
        $redirect = $this->rp->logout()->start();

        self::assertNull($redirect->state);
        self::assertNull($this->provider->endSession($redirect->url));
    }

    #[Test]
    public function onlyRegisteredPostLogoutRedirectUrisAreAccepted(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->rp->logout()->start(new LogoutRequest(postLogoutRedirectUri: 'https://attacker.example/'));
    }

    #[Test]
    public function providersWithoutEndSessionEndpointAreReported(): void
    {
        $this->provider->withMetadata(['end_session_endpoint' => null]);
        self::assertFalse($this->rp->logout()->isSupported());

        $this->expectException(ProviderIncompatibleException::class);
        $this->rp->logout()->start();
    }

    #[Test]
    public function validLogoutTokensIdentifyTheSessions(): void
    {
        $result = $this->login();
        $token = $this->rp->backChannelLogout()->handle($this->logoutRequest($this->provider->logoutToken('website', 'alice', 'sid-alice')));

        self::assertSame('https://op.test', $token->issuer);
        self::assertSame('alice', $token->subject);
        self::assertSame('sid-alice', $token->sessionId);
        self::assertTrue($token->matches($result->sessionBinding()));
        self::assertFalse($token->matches(new SessionBinding('https://op.test', 'alice', 'other-session')));
        self::assertFalse($token->matches(new SessionBinding('https://other.test', 'alice', 'sid-alice')));
        self::assertFalse($token->matches(new SessionBinding('https://op.test', 'bob', 'sid-alice')));

        $bySubject = $this->rp->backChannelLogout()->validate($this->provider->logoutToken('website', 'alice'));
        self::assertTrue($bySubject->matches(new SessionBinding('https://op.test', 'alice', 'any')), 'without sid, all sessions of the subject');
        $bySession = $this->rp->backChannelLogout()->validate($this->provider->logoutToken('website', null, 'sid-alice'));
        self::assertTrue($bySession->matches(new SessionBinding('https://op.test', 'whoever', 'sid-alice')));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidTokens(): iterable
    {
        yield 'other issuer' => [['iss' => 'https://other.test'], 'issuer'];
        yield 'other audience' => [['aud' => 'other'], 'audience'];
        yield 'no iat' => [['iat' => 'yesterday'], '"iat"'];
        yield 'iat in the future' => [['iat' => 1_900_000_000], '"iat"'];
        yield 'expired' => [['exp' => 1_700_000_000], 'expired'];
        yield 'no events' => [['events' => ['other' => []]], 'events'];
        yield 'nonce' => [['nonce' => 'n'], 'nonce'];
        yield 'no jti' => [['jti' => ''], '"jti"'];
        yield 'invalid sub' => [['sub' => 5], '"sub"'];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    #[Test]
    #[DataProvider('invalidTokens')]
    public function invalidLogoutTokensAreRejected(array $overrides, string $message): void
    {
        $this->expectException(InvalidLogoutTokenException::class);
        $this->expectExceptionMessage($message);

        $this->rp->backChannelLogout()->validate($this->provider->logoutToken('website', 'alice', null, $overrides));
    }

    #[Test]
    public function tokensWithoutSubjectAndSessionAreRejected(): void
    {
        $this->expectException(InvalidLogoutTokenException::class);

        $this->rp->backChannelLogout()->validate($this->provider->logoutToken('website', null));
    }

    #[Test]
    public function logoutTokensCannotBeReplayed(): void
    {
        $token = $this->provider->logoutToken('website', 'alice');
        $this->rp->backChannelLogout()->validate($token);

        $this->expectException(InvalidLogoutTokenException::class);
        $this->expectExceptionMessage('already used');
        $this->rp->backChannelLogout()->validate($token);
    }

    #[Test]
    public function tokensWithoutExpiryMustBeRecent(): void
    {
        $token = $this->provider->logoutToken('website', 'alice', null, ['exp' => null]);
        $this->provider->clock->advance('+10 minutes');

        $this->expectException(InvalidLogoutTokenException::class);
        $this->expectExceptionMessage('too old');
        $this->rp->backChannelLogout()->validate($token);
    }

    #[Test]
    public function idTokensAndForgedTokensAreNoLogoutTokens(): void
    {
        foreach ([
            $this->login()->idToken->raw,
            $this->provider->tokens->sign(['iss' => 'https://op.test'], SignatureAlgorithm::ES256, ['typ' => 'at+jwt']),
            'not.a.jwt',
            $this->provider->tokens->signWithSecret(['iss' => 'https://op.test', 'aud' => 'website', 'iat' => $this->provider->clock->now()->getTimestamp(), 'jti' => 'x', 'sub' => 'alice', 'events' => [LogoutToken::EVENT => []]], 'a-wrong-secret-with-more-than-32-bytes!!'),
        ] as $token) {
            try {
                $this->rp->backChannelLogout()->validate($token);
                self::fail('Expected rejection.');
            } catch (InvalidLogoutTokenException) {
                self::addToAssertionCount(1);
            }
        }
    }

    #[Test]
    public function requestsMustBePostsWithALogoutToken(): void
    {
        foreach ([new ServerRequest('GET', 'https://rp.test/bcl'), new ServerRequest('POST', 'https://rp.test/bcl')] as $request) {
            try {
                $this->rp->backChannelLogout()->handle($request);
                self::fail('Expected rejection.');
            } catch (InvalidLogoutTokenException) {
                self::addToAssertionCount(1);
            }
        }
        $body = new ServerRequest('POST', 'https://rp.test/bcl', ['Content-Type' => 'application/x-www-form-urlencoded'], 'logout_token=' . $this->provider->logoutToken('website', 'alice'));
        self::assertSame('alice', $this->rp->backChannelLogout()->handle($body)->subject, 'unparsed bodies are read too');
    }

    #[Test]
    public function frontChannelRequestsNameTheProviderSession(): void
    {
        $logout = $this->rp->frontChannelLogout();

        self::assertSame(['issuer' => 'https://op.test', 'sessionId' => 'sid-alice'], $logout->handle($this->get(['iss' => 'https://op.test', 'sid' => 'sid-alice'])));
        self::assertSame(['issuer' => 'https://op.test', 'sessionId' => null], $logout->handle($this->get([]), false));

        foreach ([[['iss' => 'https://other.test', 'sid' => 's']], [[]], [['iss' => 'https://op.test', 'sid' => '']]] as [$query]) {
            try {
                $logout->handle($this->get($query));
                self::fail('Expected rejection.');
            } catch (InvalidLogoutTokenException) {
                self::addToAssertionCount(1);
            }
        }
    }

    #[Test]
    public function sessionManagementRendersTheRpFrame(): void
    {
        $result = $this->login();

        self::assertSame('https://op.test/check-session', $this->rp->sessionManagement()->checkSessionIframe());
        self::assertNotNull($result->sessionState);
        $html = (string) $this->rp->sessionManagement()->rpFrame($result, 'https://rp.test/reauth', 5, 'n0nce');
        self::assertStringContainsString('src="https://op.test/check-session"', $html);
        self::assertStringContainsString('nonce="n0nce"', $html);
        self::assertStringContainsString('"website ' . $result->sessionState . '"', $html);
        self::assertStringContainsString('window.top.location.href="https://rp.test/reauth"', $html);
        $hostile = (string) $this->rp->sessionManagement()->rpFrame($result, 'https://rp.test/"</script><script>alert(1)//');
        self::assertStringNotContainsString('</script><script>alert', $hostile, 'values are JSON-encoded for scripts');
        self::assertStringContainsString('5000', $html);

        $withoutState = new AuthenticationResult($result->idToken, $result->tokens);
        self::assertNull($this->rp->sessionManagement()->rpFrame($withoutState, 'https://rp.test/reauth'));
    }

    #[Test]
    public function providersWithoutSessionManagementGetNoFrame(): void
    {
        $this->provider->withMetadata(['check_session_iframe' => null]);

        self::assertNull($this->rp->sessionManagement()->checkSessionIframe());
        self::assertNull($this->rp->sessionManagement()->rpFrame($this->login(), 'https://rp.test/reauth'));
    }

    private function login(): AuthenticationResult
    {
        $session = [];
        $redirect = $this->rp->authorize();
        new ArrayTransactionStore($session)->save($redirect->transaction);
        $callback = $this->provider->authorize($redirect->url);
        parse_str((string) parse_url($callback, \PHP_URL_QUERY), $query);

        return $this->rp->handleCallback(new ServerRequest('GET', $callback)->withQueryParams($query), new ArrayTransactionStore($session));
    }

    private function logoutRequest(string $token): ServerRequest
    {
        return new ServerRequest('POST', 'https://rp.test/bcl')->withParsedBody(['logout_token' => $token]);
    }

    /**
     * @param array<string, string> $query
     */
    private function get(array $query): ServerRequest
    {
        return new ServerRequest('GET', 'https://rp.test/fcl')->withQueryParams($query);
    }
}
