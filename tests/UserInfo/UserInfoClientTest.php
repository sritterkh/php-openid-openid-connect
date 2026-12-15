<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\UserInfo;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Exception\InvalidGrantException;
use Sritterkh\OAuth\Exception\OAuthErrorException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransportException;
use Sritterkh\OAuth\Token\TokenSet;
use Sritterkh\OpenIdConnect\Configuration\IdTokenDecryption;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfigurationBuilder;
use Sritterkh\OpenIdConnect\Exception\InvalidUserInfoException;
use Sritterkh\OpenIdConnect\IdToken\IdToken;
use Sritterkh\OpenIdConnect\RelyingParty;
use Sritterkh\OpenIdConnect\Tests\Fixtures\TestProvider;
use Sritterkh\OpenIdConnect\UserInfo\UserInfo;
use Sritterkh\OpenIdConnect\UserInfo\UserInfoClient;

#[CoversClass(UserInfoClient::class)]
#[CoversClass(UserInfo::class)]
#[CoversClass(InvalidUserInfoException::class)]
final class UserInfoClientTest extends TestCase
{
    private TestProvider $provider;
    private IdToken $idToken;
    private TokenSet $tokens;

    protected function setUp(): void
    {
        $this->provider = new TestProvider();
        $this->idToken = new IdToken('raw', ['sub' => 'user-123']);
        $this->tokens = new TokenSet('at-1', 'Bearer');
    }

    #[Test]
    public function jsonResponsesAreAccepted(): void
    {
        $userInfo = $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);

        self::assertSame('user-123', $userInfo->subject());
        self::assertFalse($userInfo->signed);
        self::assertSame('alice@example.org', $userInfo->claims()->email());
        $request = $this->provider->http->requestsTo(TestProvider::ISSUER . '/userinfo')[0] ?? null;
        self::assertSame('Bearer at-1', $request?->getHeaderLine('Authorization'));
    }

    #[Test]
    public function aDifferentSubjectIsRejected(): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, ['sub' => 'attacker']);

        $this->expectException(InvalidUserInfoException::class);
        $this->expectExceptionMessage('"sub" does not match');

        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function bearerErrorsBecomeProtocolErrors(): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 401, '', ['WWW-Authenticate' => 'Bearer error="invalid_token", error_description="expired"']);

        try {
            $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
            self::fail('Expected an exception.');
        } catch (OAuthErrorException $e) {
            self::assertSame('invalid_token', $e->error);
            self::assertSame('expired', $e->errorDescription);
        }
    }

    #[Test]
    public function errorsWithoutChallengeDefaultToInvalidToken(): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 403, '');

        $this->expectException(OAuthErrorException::class);
        $this->expectExceptionMessage('"invalid_token"');

        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function otherStatusesAreTransportErrors(): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 502, '');

        $this->expectException(TransportException::class);

        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function malformedJsonIsRejected(): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, '["sub"]');
        try {
            $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
            self::fail('Expected an exception.');
        } catch (InvalidUserInfoException $e) {
            self::assertStringContainsString('not a JSON object', $e->getMessage());
        }

        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, '{"sub":');
        $this->expectException(InvalidUserInfoException::class);
        $this->expectExceptionMessage('not valid JSON');
        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function signedResponsesAreVerified(): void
    {
        $this->respondWithJwt(['iss' => TestProvider::ISSUER, 'aud' => TestProvider::CLIENT_ID, 'sub' => 'user-123', 'email' => 'signed@example.org']);

        $userInfo = $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);

        self::assertTrue($userInfo->signed);
        self::assertSame('signed@example.org', $userInfo->claims()->email());
    }

    #[Test]
    public function signedResponsesNeedTheRightIssuerAndAudience(): void
    {
        $this->respondWithJwt(['iss' => 'https://evil.example', 'aud' => TestProvider::CLIENT_ID, 'sub' => 'user-123']);
        try {
            $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
            self::fail('Expected an exception.');
        } catch (InvalidUserInfoException $e) {
            self::assertStringContainsString('"iss"', $e->getMessage());
        }

        $this->respondWithJwt(['iss' => TestProvider::ISSUER, 'aud' => ['other'], 'sub' => 'user-123']);
        $this->expectException(InvalidUserInfoException::class);
        $this->expectExceptionMessage('not an audience');
        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function badSignaturesAreRejected(): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, 'not.a.jwt', ['Content-Type' => 'application/jwt']);

        $this->expectException(InvalidUserInfoException::class);
        $this->expectExceptionMessage('the response JWT is invalid');

        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function encryptedResponsesAreDecrypted(): void
    {
        $key = new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm, 'enc');
        $configuration = TestProvider::configuration(customize: static fn(RelyingPartyConfigurationBuilder $b) => $b->idTokenDecryption(new IdTokenDecryption(KeyReference::inline((string) json_encode($key->toArray())))));
        $signed = $this->provider->tokens->sign(['iss' => TestProvider::ISSUER, 'aud' => TestProvider::CLIENT_ID, 'sub' => 'user-123']);
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, $this->provider->tokens->encrypt($signed, $key->toPublic()), ['Content-Type' => 'application/jwt']);

        self::assertTrue($this->provider->relyingParty($configuration)->userInfo($this->tokens, $this->idToken)->signed);

        $plainJson = $this->provider->tokens->encrypt('{"sub":"user-123","name":"Encrypted only"}', $key->toPublic());
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, $plainJson, ['Content-Type' => 'application/jwt']);
        self::assertSame('Encrypted only', $this->provider->relyingParty($configuration)->userInfo($this->tokens, $this->idToken)->claims()->name());
    }

    #[Test]
    public function encryptedResponsesNeedKeys(): void
    {
        $key = new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm);
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, $this->provider->tokens->encrypt('{"sub":"user-123"}', $key->toPublic()), ['Content-Type' => 'application/jwt']);

        $this->expectException(InvalidUserInfoException::class);
        $this->expectExceptionMessage('no decryption keys are configured');

        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function aProviderWithoutEndpointIsIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);

        $this->provider->relyingParty(TestProvider::configuration(['userinfo_endpoint' => null]))->userInfo($this->tokens, $this->idToken);
    }

    #[Test]
    public function theCallbackIncludesUserInfoUnlessDisabled(): void
    {
        $result = $this->login($this->provider->relyingParty());
        self::assertSame('Alice Example', $result->claims()->name());
        self::assertTrue($result->claims()->emailVerified());
        self::assertSame('user-123', $result->userInfo?->subject());

        $withoutUserInfo = $this->login($this->provider->relyingParty(TestProvider::configuration(customize: static fn(RelyingPartyConfigurationBuilder $b) => $b->fetchUserInfo(false))));
        self::assertNull($withoutUserInfo->userInfo);
        self::assertNull($withoutUserInfo->claims()->name());
    }

    #[Test]
    public function invalidGrantErrorsPassThrough(): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 401, '', ['WWW-Authenticate' => 'Bearer error="invalid_grant"']);

        $this->expectException(InvalidGrantException::class);

        $this->provider->relyingParty()->userInfo($this->tokens, $this->idToken);
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function respondWithJwt(array $claims): void
    {
        $this->provider->http->respond('GET', TestProvider::ISSUER . '/userinfo', 200, $this->provider->tokens->sign($claims), ['Content-Type' => 'application/jwt; charset=utf-8']);
    }

    private function login(RelyingParty $rp): \Sritterkh\OpenIdConnect\AuthenticationResult
    {
        $transaction = $rp->authorize()->transaction;
        $this->provider->tokenEndpointReturns((string) $transaction->string('oidc_nonce'));

        return $rp->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }
}
