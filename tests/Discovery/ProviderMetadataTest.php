<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Discovery;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OpenIdConnect\Discovery\ProviderMetadata;
use Sritterkh\OpenIdConnect\Tests\Fixtures\TestProvider;

#[CoversClass(ProviderMetadata::class)]
final class ProviderMetadataTest extends TestCase
{
    #[Test]
    public function itExposesTheOpenIdConnectMembers(): void
    {
        $metadata = ProviderMetadata::fromMetadata(AuthorizationServerMetadata::fromArray(TestProvider::metadata([
            'end_session_endpoint' => 'https://op.example/logout',
            'userinfo_signing_alg_values_supported' => ['ES256'],
            'acr_values_supported' => ['phr', 'phrh'],
            'claims_supported' => ['sub', 'email'],
        ])));

        self::assertSame(TestProvider::ISSUER, $metadata->issuer());
        self::assertSame('https://op.example/userinfo', $metadata->userInfoEndpoint());
        self::assertSame('https://op.example/logout', $metadata->endSessionEndpoint());
        self::assertSame('https://op.example/jwks', $metadata->jwksUri());
        self::assertSame(['ES256', 'RS256', 'PS256', 'HS256'], $metadata->idTokenSigningAlgValuesSupported());
        self::assertSame(['ES256'], $metadata->userInfoSigningAlgValuesSupported());
        self::assertSame(['phr', 'phrh'], $metadata->acrValuesSupported());
        self::assertSame(['sub', 'email'], $metadata->claimsSupported());
        self::assertContains('create', $metadata->promptValuesSupported() ?? []);
        self::assertTrue($metadata->claimsParameterSupported());
        self::assertSame([], ProviderMetadata::violations($metadata->metadata));
    }

    #[Test]
    public function absentMembersAreNull(): void
    {
        $metadata = ProviderMetadata::fromMetadata(AuthorizationServerMetadata::fromArray(['issuer' => TestProvider::ISSUER]));

        self::assertNull($metadata->userInfoEndpoint());
        self::assertNull($metadata->endSessionEndpoint());
        self::assertSame([], $metadata->idTokenSigningAlgValuesSupported());
        self::assertNull($metadata->promptValuesSupported());
        self::assertFalse($metadata->claimsParameterSupported());
        self::assertCount(5, ProviderMetadata::violations($metadata->metadata));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidMembers(): iterable
    {
        yield 'list as string' => [['subject_types_supported' => 'public'], '"subject_types_supported" must be an array of strings'];
        yield 'session iframe not a string' => [['check_session_iframe' => 5], '"check_session_iframe" must be a URL'];
        yield 'flag as string' => [['claims_parameter_supported' => 'yes'], '"claims_parameter_supported" must be a boolean'];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    #[Test]
    #[DataProvider('invalidMembers')]
    public function invalidMembersAreReported(array $overrides, string $message): void
    {
        $violations = ProviderMetadata::violations(AuthorizationServerMetadata::fromArray(TestProvider::metadata($overrides)));

        self::assertSame(['The provider metadata member ' . $message . '.'], $violations);
    }
}
