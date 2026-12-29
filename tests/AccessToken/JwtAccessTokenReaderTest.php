<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\AccessToken;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Jwks\StaticKeySetProvider;
use Sritterkh\OAuthTestKit\Token\TokenFactory;
use Sritterkh\OpenIdConnect\AccessToken\JwtAccessTokenReader;
use Sritterkh\OpenIdConnect\Exception\InvalidAccessTokenException;

#[CoversClass(JwtAccessTokenReader::class)]
#[CoversClass(InvalidAccessTokenException::class)]
final class JwtAccessTokenReaderTest extends TestCase
{
    private const ISSUER = 'https://op.example';

    private static ?TokenFactory $tokens = null;
    private DateTimeImmutable $now;

    protected function setUp(): void
    {
        $this->now = new DateTimeImmutable('2026-12-29 12:00:00 UTC');
    }

    #[Test]
    public function theClaimsOfAValidJwtAccessTokenAreRead(): void
    {
        $token = self::tokens()->sign($this->claims(['realm_access' => ['roles' => ['editor']], 'aud' => 'https://api.example']), header: ['typ' => 'at+jwt']);

        $claims = $this->read($token);

        self::assertSame(['roles' => ['editor']], $claims['realm_access']);
        self::assertSame('https://api.example', $claims['aud'], 'the audience names the resource server and is not checked');
    }

    #[Test]
    public function tokensWithTheGenericJwtTypeOrWithoutTypeAreAccepted(): void
    {
        self::assertSame('user-1', $this->read(self::tokens()->sign($this->claims()))['sub']);
        self::assertSame('user-1', $this->read(self::tokens()->sign($this->claims(), header: []))['sub']);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function invalidTokens(): iterable
    {
        $tokens = self::tokens();
        $now = new DateTimeImmutable('2026-12-29 12:00:00 UTC');
        $claims = ['iss' => self::ISSUER, 'sub' => 'user-1', 'exp' => $now->getTimestamp() + 300, 'iat' => $now->getTimestamp()];

        yield 'opaque' => ['an-opaque-access-token', 'it is not a JWT'];
        yield 'other issuer' => [$tokens->sign(['iss' => 'https://evil.example'] + $claims), '"iss" does not match'];
        yield 'expired' => [$tokens->sign(['exp' => $now->getTimestamp() - 61] + $claims), 'has expired'];
        yield 'without expiry' => [$tokens->sign(array_diff_key($claims, ['exp' => true])), '"exp" is missing'];
        yield 'not yet valid' => [$tokens->sign(['nbf' => $now->getTimestamp() + 600] + $claims), 'not yet valid'];
        yield 'logout token' => [$tokens->sign($claims, header: ['typ' => 'logout+jwt']), 'not an access token'];
        yield 'signed with a secret' => [$tokens->signWithSecret($claims, str_repeat('s', 32)), 'the signature is invalid'];
        yield 'signed by another key' => [$tokens->sign($claims, key: new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256)), 'the signature is invalid'];
        yield 'encrypted' => [$tokens->encrypt($tokens->sign($claims), new WebTokenKeyGenerator()->generateEncryptionKey(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm)), 'it is encrypted'];
    }

    #[Test]
    #[DataProvider('invalidTokens')]
    public function invalidTokensHaveNoClaims(string $token, string $reason): void
    {
        try {
            $this->read($token);
            self::fail('The token was accepted.');
        } catch (InvalidAccessTokenException $exception) {
            self::assertStringContainsString($reason, $exception->getMessage());
            self::assertSame(ErrorCode::InvalidAccessToken, $exception->errorCode());
        }
    }

    #[Test]
    public function onlyAsymmetricAlgorithmsAreAllowed(): void
    {
        $this->expectException(InvalidAccessTokenException::class);
        $this->expectExceptionMessage('no asymmetric signature algorithm');

        $this->read(self::tokens()->sign($this->claims()), [SignatureAlgorithm::HS256]);
    }

    /**
     * @param array<string, mixed> $overrides
     *
     * @return array<string, mixed>
     */
    private function claims(array $overrides = []): array
    {
        return $overrides + ['iss' => self::ISSUER, 'sub' => 'user-1', 'exp' => $this->now->getTimestamp() + 300, 'iat' => $this->now->getTimestamp()];
    }

    /**
     * @param list<SignatureAlgorithm> $algorithms
     *
     * @return array<string, mixed>
     */
    private function read(string $token, array $algorithms = [SignatureAlgorithm::ES256, SignatureAlgorithm::HS256]): array
    {
        return new JwtAccessTokenReader(new WebTokenJoseProvider(), new StaticKeySetProvider(self::tokens()->publicKeys()))
            ->read($token, self::ISSUER, $algorithms, $this->now, 60);
    }

    /**
     * One key set for data providers and tests (data providers run before the test class is set up).
     */
    private static function tokens(): TokenFactory
    {
        return self::$tokens ??= new TokenFactory();
    }
}
