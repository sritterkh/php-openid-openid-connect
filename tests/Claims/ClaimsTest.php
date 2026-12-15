<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Claims;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\OAuth\Jwks\StaticKeySetProvider;
use Sritterkh\OAuth\Profile\EffectivePolicy;
use Sritterkh\OAuthTestKit\Http\RoutingHttpClient;
use Sritterkh\OAuthTestKit\TestEnvironment;
use Sritterkh\OAuthTestKit\Token\TokenFactory;
use Sritterkh\OpenIdConnect\Claims\Claims;
use Sritterkh\OpenIdConnect\Claims\ClaimSourceProcessor;

#[CoversClass(Claims::class)]
#[CoversClass(ClaimSourceProcessor::class)]
final class ClaimsTest extends TestCase
{
    #[Test]
    public function standardClaimsAreTyped(): void
    {
        $claims = new Claims([
            'sub' => 'u', 'name' => 'Jane Doe', 'given_name' => 'Jane', 'family_name' => 'Doe', 'middle_name' => 'M',
            'nickname' => 'jd', 'preferred_username' => 'j.doe', 'profile' => 'https://p.example', 'picture' => 'https://p.example/a.png',
            'website' => 'https://jane.example', 'email' => 'jane@example.org', 'email_verified' => true, 'gender' => 'female',
            'birthdate' => '1990-01-01', 'zoneinfo' => 'Europe/Berlin', 'locale' => 'de-DE', 'phone_number' => '+49 30 1234',
            'phone_number_verified' => 'true', 'address' => ['locality' => 'Berlin', 'country' => 'DE', 'invalid' => 5],
            'updated_at' => 1700000000,
        ]);

        self::assertSame('u', $claims->subject());
        self::assertSame('Jane Doe', $claims->name());
        self::assertSame('Jane', $claims->givenName());
        self::assertSame('Doe', $claims->familyName());
        self::assertSame('M', $claims->middleName());
        self::assertSame('jd', $claims->nickname());
        self::assertSame('j.doe', $claims->preferredUsername());
        self::assertSame('https://p.example', $claims->profile());
        self::assertSame('https://p.example/a.png', $claims->picture());
        self::assertSame('https://jane.example', $claims->website());
        self::assertSame('jane@example.org', $claims->email());
        self::assertTrue($claims->emailVerified());
        self::assertSame('female', $claims->gender());
        self::assertSame('1990-01-01', $claims->birthdate());
        self::assertSame('Europe/Berlin', $claims->zoneinfo());
        self::assertSame('de-DE', $claims->locale());
        self::assertSame('+49 30 1234', $claims->phoneNumber());
        self::assertFalse($claims->phoneNumberVerified(), 'only boolean true counts');
        self::assertSame(['locality' => 'Berlin', 'country' => 'DE'], $claims->address());
        self::assertSame(1700000000, $claims->updatedAt());
        self::assertTrue($claims->has('gender'));
        self::assertNull($claims->get('missing'));
        self::assertCount(20, $claims->all());
    }

    #[Test]
    public function absentClaimsAreNull(): void
    {
        $claims = new Claims([]);

        self::assertSame('', $claims->subject());
        self::assertNull($claims->email());
        self::assertFalse($claims->emailVerified());
        self::assertNull($claims->address());
        self::assertNull($claims->updatedAt());
    }

    #[Test]
    public function userInfoOverridesUserClaimsButNeverProtocolClaims(): void
    {
        $merged = Claims::merge(
            ['iss' => 'https://op.example', 'sub' => 'u', 'aud' => 'rp', 'nonce' => 'n', 'name' => 'Old', 'email' => 'old@example.org'],
            ['sub' => 'other', 'iss' => 'https://evil.example', 'name' => 'New', 'locale' => 'de'],
        );

        self::assertSame(['sub' => 'u', 'name' => 'New', 'email' => 'old@example.org', 'locale' => 'de'], $merged->all());
    }

    #[Test]
    public function aggregatedAndDistributedClaimsOfTrustedProvidersAreResolved(): void
    {
        $bank = new TokenFactory();
        $http = new RoutingHttpClient()->on('GET', 'https://bank.example/claims', static function ($request) use ($bank) {
            return RoutingHttpClient::response(200, $request->getHeaderLine('Authorization') === 'Bearer token-1' ? $bank->sign(['iss' => 'https://bank.example', 'credit_score' => 650]) : '');
        });
        $test = new TestEnvironment($http);
        $resolver = new FixedResolver(['https://bank.example' => new StaticKeySetProvider($bank->publicKeys())]);

        $claims = new ClaimSourceProcessor($resolver, $test->environment, EffectivePolicy::create([]))->process([
            'sub' => 'u',
            '_claim_names' => ['address' => 'src1', 'payment_info' => 'src1', 'credit_score' => 'src2', 'untrusted' => 'src3'],
            '_claim_sources' => [
                'src1' => ['JWT' => $bank->sign(['iss' => 'https://bank.example', 'address' => ['country' => 'DE'], 'payment_info' => 'Visa', 'exp' => 1], SignatureAlgorithm::ES256)],
                'src2' => ['endpoint' => 'https://bank.example/claims', 'access_token' => 'token-1'],
                'src3' => ['JWT' => new TokenFactory()->sign(['iss' => 'https://unknown.example', 'untrusted' => true])],
            ],
        ]);

        self::assertSame(['sub' => 'u', 'address' => ['country' => 'DE'], 'payment_info' => 'Visa', 'credit_score' => 650], $claims);
    }

    #[Test]
    public function brokenSourcesAreSkipped(): void
    {
        $http = new RoutingHttpClient()->respond('GET', 'https://claims.example/fail', 500, '');
        $test = new TestEnvironment($http);
        $keys = new TokenFactory();
        $resolver = new FixedResolver(['https://claims.example' => new StaticKeySetProvider(new JwkSet())]);

        $claims = new ClaimSourceProcessor($resolver, $test->environment, EffectivePolicy::create([]))->process([
            'sub' => 'u',
            '_claim_names' => ['a' => 's1', 'b' => 's2', 'c' => 's3', 'd' => 's4'],
            '_claim_sources' => [
                's1' => ['endpoint' => 'https://claims.example/fail'],
                's2' => ['endpoint' => 'http://claims.example/insecure'],
                's3' => ['JWT' => $keys->sign(['iss' => 'https://claims.example', 'c' => 1])],
                's4' => ['JWT' => 'not-a-jwt'],
            ],
        ]);

        self::assertSame(['sub' => 'u'], $claims);
        self::assertSame(['sub' => 'u'], new ClaimSourceProcessor($resolver, $test->environment, EffectivePolicy::create([]))->process(['sub' => 'u', '_claim_names' => 'invalid']));
    }
}
