<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\IdToken;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Jwks\StaticKeySetProvider;
use Sritterkh\OAuthTestKit\Token\TokenFactory;
use Sritterkh\OpenIdConnect\Exception\AuthenticationRequirementException;
use Sritterkh\OpenIdConnect\Exception\InvalidIdTokenException;
use Sritterkh\OpenIdConnect\IdToken\IdToken;
use Sritterkh\OpenIdConnect\IdToken\IdTokenExpectations;
use Sritterkh\OpenIdConnect\IdToken\IdTokenValidator;
use Sritterkh\OpenIdConnect\Request\EapAcr;

#[CoversClass(IdTokenValidator::class)]
#[CoversClass(IdTokenExpectations::class)]
#[CoversClass(IdToken::class)]
#[CoversClass(InvalidIdTokenException::class)]
#[CoversClass(AuthenticationRequirementException::class)]
final class IdTokenValidatorTest extends TestCase
{
    private const ISSUER = 'https://op.example';
    private const CLIENT = 'rp-1';
    private const SECRET = 'a-client-secret-that-is-at-least-32-bytes-long';

    private static TokenFactory $tokens;
    private DateTimeImmutable $now;

    public static function setUpBeforeClass(): void
    {
        self::$tokens = new TokenFactory();
    }

    protected function setUp(): void
    {
        $this->now = new DateTimeImmutable('2026-12-14 12:00:00 UTC');
    }

    #[Test]
    public function aValidIdTokenIsAccepted(): void
    {
        $token = $this->sign(['nonce' => 'n-1', 'acr' => 'phr', 'amr' => ['hwk', 'user'], 'azp' => self::CLIENT, 'sid' => 's-1', 'at_hash' => TokenFactory::accessTokenHash('at')]);

        $idToken = $this->validate($token, $this->expect(nonce: 'n-1', accessToken: 'at'));

        self::assertSame(self::ISSUER, $idToken->issuer());
        self::assertSame('user-123', $idToken->subject());
        self::assertSame([self::CLIENT], $idToken->audience());
        self::assertSame('n-1', $idToken->nonce());
        self::assertSame('phr', $idToken->acr());
        self::assertSame(['hwk', 'user'], $idToken->amr());
        self::assertSame(self::CLIENT, $idToken->authorizedParty());
        self::assertSame('s-1', $idToken->sessionId());
        self::assertSame($this->now->getTimestamp() + 300, $idToken->expiresAt()->getTimestamp());
        self::assertSame($this->now->getTimestamp(), $idToken->issuedAt()->getTimestamp());
        self::assertSame($this->now->getTimestamp() - 10, $idToken->authTime()?->getTimestamp());
        self::assertSame('s-1', $idToken->claim('sid'));
        self::assertSame($token, $idToken->raw);
        self::assertSame('ES256-key', $idToken->header['kid']);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, string}>
     */
    public static function invalidClaims(): iterable
    {
        yield 'wrong issuer' => [['iss' => 'https://evil.example'], [], '"iss" does not match'];
        yield 'missing subject' => [['sub' => null], [], '"sub" is missing'];
        yield 'subject too long' => [['sub' => str_repeat('a', 256)], [], '"sub" is missing or invalid'];
        yield 'missing audience' => [['aud' => null], [], '"aud" is missing'];
        yield 'empty audience list' => [['aud' => []], [], '"aud" is missing'];
        yield 'other audience' => [['aud' => 'other-client'], [], 'the client is not an audience'];
        yield 'untrusted extra audience' => [['aud' => [self::CLIENT, 'api'], 'azp' => self::CLIENT], [], 'untrusted audiences (api)'];
        yield 'multiple audiences without azp' => [['aud' => [self::CLIENT, 'api']], ['trustedAudiences' => ['api']], '"azp" is required'];
        yield 'foreign azp' => [['azp' => 'other-client'], [], '"azp" is not the client'];
        yield 'missing exp' => [['exp' => null], [], '"exp" is missing'];
        yield 'expired' => [['exp' => 1797249540 - 60], [], 'has expired'];
        yield 'missing iat' => [['iat' => null], [], '"iat" is missing'];
        yield 'iat in the future' => [['iat' => 1797249600 + 61], [], '"iat" is in the future'];
        yield 'not yet valid' => [['nbf' => 1797249600 + 61], [], 'not yet valid'];
        yield 'wrong nonce' => [['nonce' => 'other'], ['nonce' => 'n-1'], '"nonce" does not match'];
        yield 'missing nonce' => [[], ['nonce' => 'n-1'], '"nonce" does not match'];
        yield 'auth_time missing with max_age' => [['auth_time' => null], ['maxAge' => 300], '"auth_time" is required'];
        yield 'auth_time missing when required' => [['auth_time' => null], ['requireAuthTime' => true], '"auth_time" is required'];
        yield 'auth_time not an integer' => [['auth_time' => '1'], [], '"auth_time" is not an integer'];
        yield 'wrong at_hash' => [['at_hash' => 'wrong'], ['accessToken' => 'at'], '"at_hash" does not match'];
        yield 'invalid amr' => [['amr' => 'pwd'], [], '"amr" is not a list of strings'];
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $expectations
     */
    #[Test]
    #[DataProvider('invalidClaims')]
    public function invalidClaimsAreRejected(array $claims, array $expectations, string $message): void
    {
        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage($message);

        $this->validate($this->sign($claims), $this->expectFrom($expectations));
    }

    #[Test]
    public function timeChecksTolerateTheClockSkew(): void
    {
        $token = $this->sign(['exp' => $this->now->getTimestamp() - 59, 'iat' => $this->now->getTimestamp() + 59, 'nbf' => $this->now->getTimestamp() + 59]);

        self::assertSame('user-123', $this->validate($token, $this->expect())->subject());
    }

    #[Test]
    public function trustedAudiencesAndMatchingAzpAreAccepted(): void
    {
        $token = $this->sign(['aud' => [self::CLIENT, 'api'], 'azp' => self::CLIENT]);

        self::assertSame([self::CLIENT, 'api'], $this->validate($token, $this->expect(trustedAudiences: ['api']))->audience());
    }

    #[Test]
    public function anOldAuthenticationViolatesMaxAge(): void
    {
        $token = $this->sign(['auth_time' => $this->now->getTimestamp() - 400]);

        try {
            $this->validate($token, $this->expect(maxAge: 300));
            self::fail('Expected an exception.');
        } catch (AuthenticationRequirementException $e) {
            self::assertTrue($e->isUserFacing());
            self::assertStringContainsString('sign in again', $e->publicMessage());
            self::assertSame(300, $e->context()['max_age']);
        }
    }

    #[Test]
    public function aRequiredAcrMustBeAchieved(): void
    {
        $this->expectException(AuthenticationRequirementException::class);
        $this->expectExceptionMessage('authentication context class');

        $this->validate($this->sign(['acr' => 'pwd']), $this->expect(requiredAcr: [EapAcr::PHISHING_RESISTANT]));
    }

    #[Test]
    public function aStrongerAcrSatisfiesTheRequirement(): void
    {
        $idToken = $this->validate($this->sign(['acr' => EapAcr::PHISHING_RESISTANT_HARDWARE]), $this->expect(requiredAcr: [EapAcr::PHISHING_RESISTANT]));

        self::assertSame('phrh', $idToken->acr());
    }

    #[Test]
    public function otherJwtTypesAreRejected(): void
    {
        $token = self::$tokens->sign(TokenFactory::idTokenClaims(self::ISSUER, self::CLIENT, $this->now), SignatureAlgorithm::ES256, ['typ' => 'logout+jwt']);

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('"logout+jwt" is not an ID token');

        $this->validate($token, $this->expect());
    }

    #[Test]
    public function tokensWithoutTypeAreAccepted(): void
    {
        $token = self::$tokens->sign(TokenFactory::idTokenClaims(self::ISSUER, self::CLIENT, $this->now), SignatureAlgorithm::RS256, []);

        self::assertSame([], $this->validate($token, $this->expect())->amr());
    }

    #[Test]
    public function algorithmsOutsideTheExpectationsAreRejected(): void
    {
        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('the signature is invalid');

        $this->validate($this->sign([], SignatureAlgorithm::PS256), $this->expect(algorithms: [SignatureAlgorithm::ES256]));
    }

    #[Test]
    public function unsignedTokensAreRejected(): void
    {
        $token = Base64Url::encode('{"alg":"none"}') . '.' . Base64Url::encode((string) json_encode(TokenFactory::idTokenClaims(self::ISSUER, self::CLIENT, $this->now))) . '.';

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('unsigned ID tokens are never accepted');

        $this->validate($token, $this->expect());
    }

    #[Test]
    public function tokensOfUnknownKeysAreRejected(): void
    {
        $foreignKey = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'ES256-key');
        $token = self::$tokens->sign(TokenFactory::idTokenClaims(self::ISSUER, self::CLIENT, $this->now), SignatureAlgorithm::ES256, ['typ' => 'JWT'], $foreignKey);

        $this->expectException(InvalidIdTokenException::class);

        $this->validate($token, $this->expect());
    }

    #[Test]
    public function hmacSignedTokensUseTheClientSecret(): void
    {
        $token = self::$tokens->signWithSecret(TokenFactory::idTokenClaims(self::ISSUER, self::CLIENT, $this->now), self::SECRET);
        $secretKeys = new JwkSet(Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode(self::SECRET)]));

        self::assertSame('user-123', $this->validate($token, $this->expect(algorithms: [SignatureAlgorithm::HS256], symmetricKeys: $secretKeys))->subject());

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('no client secret is available');
        $this->validate($token, $this->expect(algorithms: [SignatureAlgorithm::HS256]));
    }

    #[Test]
    public function encryptedIdTokensAreDecrypted(): void
    {
        $encryptionKey = new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm, 'enc');
        $token = self::$tokens->encrypt($this->sign(), $encryptionKey->toPublic());

        $idToken = $this->validate($token, $this->expect(decryptionKeys: new JwkSet($encryptionKey)));

        self::assertSame('user-123', $idToken->subject());
        self::assertSame(3, substr_count($idToken->raw, '.') + 1, 'the raw token is the inner JWS');
    }

    #[Test]
    public function unencryptedTokensAreRejectedIfEncryptionIsExpected(): void
    {
        $key = new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm);

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('must be encrypted');

        $this->validate($this->sign(), $this->expect(decryptionKeys: new JwkSet($key)));
    }

    #[Test]
    public function encryptedTokensWithoutConfiguredKeysAreRejected(): void
    {
        $key = new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm);

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('no decryption keys are configured');

        $this->validate(self::$tokens->encrypt($this->sign(), $key->toPublic()), $this->expect());
    }

    #[Test]
    public function undecryptableTokensAreRejected(): void
    {
        $key = new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm, 'k');
        $other = new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm, 'k');

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('cannot be decrypted');

        $this->validate(self::$tokens->encrypt($this->sign(), $key->toPublic()), $this->expect(decryptionKeys: new JwkSet($other)));
    }

    #[Test]
    public function nonJwtsAreRejected(): void
    {
        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('not a JWT');

        $this->validate('opaque-token', $this->expect());
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function sign(array $claims = [], SignatureAlgorithm $algorithm = SignatureAlgorithm::ES256): string
    {
        return self::$tokens->sign(TokenFactory::idTokenClaims(self::ISSUER, self::CLIENT, $this->now, $claims), $algorithm);
    }

    /**
     * @param list<SignatureAlgorithm> $algorithms
     * @param list<string>             $requiredAcr
     * @param list<string>             $trustedAudiences
     */
    private function expect(
        ?string $nonce = null,
        ?int $maxAge = null,
        bool $requireAuthTime = false,
        array $requiredAcr = [],
        ?string $accessToken = null,
        array $trustedAudiences = [],
        array $algorithms = [SignatureAlgorithm::ES256, SignatureAlgorithm::RS256, SignatureAlgorithm::PS256],
        ?JwkSet $decryptionKeys = null,
        ?JwkSet $symmetricKeys = null,
    ): IdTokenExpectations {
        return new IdTokenExpectations(
            self::ISSUER,
            self::CLIENT,
            $this->now,
            $algorithms,
            60,
            $nonce,
            $maxAge,
            $requireAuthTime,
            $requiredAcr,
            $accessToken,
            $trustedAudiences,
            $decryptionKeys,
            [KeyEncryptionAlgorithm::RsaOaep256],
            [ContentEncryptionAlgorithm::A256Gcm],
            $symmetricKeys,
        );
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function expectFrom(array $overrides): IdTokenExpectations
    {
        $nonce = $overrides['nonce'] ?? null;
        $maxAge = $overrides['maxAge'] ?? null;
        $accessToken = $overrides['accessToken'] ?? null;
        $trusted = $overrides['trustedAudiences'] ?? [];
        self::assertTrue($nonce === null || \is_string($nonce));
        self::assertTrue($maxAge === null || \is_int($maxAge));
        self::assertTrue($accessToken === null || \is_string($accessToken));
        self::assertIsArray($trusted);

        return $this->expect(
            nonce: $nonce,
            maxAge: $maxAge,
            requireAuthTime: ($overrides['requireAuthTime'] ?? false) === true,
            accessToken: $accessToken,
            trustedAudiences: array_values(array_filter($trusted, is_string(...))),
        );
    }

    private function validate(string $token, IdTokenExpectations $expectations): IdToken
    {
        return new IdTokenValidator(new WebTokenJoseProvider(), new StaticKeySetProvider(self::$tokens->publicKeys()))->validate($token, $expectations);
    }
}
