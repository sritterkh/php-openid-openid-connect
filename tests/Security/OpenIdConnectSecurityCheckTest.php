<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect\Tests\Security;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\OAuth\Client\ClientConfiguration;
use Authwerk\OAuth\Credential\KeyReference;
use Authwerk\OAuth\Security\AssessmentSubject;
use Authwerk\OAuth\Security\Finding;
use Authwerk\OAuth\Security\SecurityRating;
use Authwerk\OpenIdConnect\Configuration\IdTokenDecryption;
use Authwerk\OpenIdConnect\Configuration\RelyingPartyConfigurationBuilder;
use Authwerk\OpenIdConnect\Security\OpenIdConnectSecurityCheck;
use Authwerk\OpenIdConnect\Tests\Fixtures\TestProvider;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(OpenIdConnectSecurityCheck::class)]
final class OpenIdConnectSecurityCheckTest extends TestCase
{
    #[Test]
    public function openIdConnectOptionsAreAssessed(): void
    {
        $configuration = TestProvider::configuration(['userinfo_signing_alg_values_supported' => ['ES256']], static fn(RelyingPartyConfigurationBuilder $b) => $b
            ->idTokenSigningAlgorithm(SignatureAlgorithm::ES256)
            ->trustedAudiences('api')
            ->idTokenDecryption(new IdTokenDecryption(KeyReference::file('/k.pem'))));

        $findings = iterator_to_array(new OpenIdConnectSecurityCheck()->assess(new AssessmentSubject($configuration->client, $configuration->client->staticMetadata)), false);

        self::assertSame(
            ['id_token.algorithm_pinned' => 'excellent', 'id_token.additional_audiences' => 'acceptable', 'id_token.encrypted' => 'excellent', 'userinfo.signing_available' => 'good'],
            array_combine(array_map(static fn(Finding $f): string => $f->id, $findings), array_map(static fn(Finding $f): string => $f->rating->value, $findings)),
        );
    }

    #[Test]
    public function plainOAuthClientsAreIgnored(): void
    {
        $configuration = ClientConfiguration::builder('oauth')->issuer('https://op.example')->clientId('c')->build();

        self::assertSame([], iterator_to_array(new OpenIdConnectSecurityCheck()->assess(new AssessmentSubject($configuration)), false));
    }

    #[Test]
    public function theRelyingPartyIncludesTheCheck(): void
    {
        $provider = new TestProvider();
        $configuration = TestProvider::configuration(customize: static fn(RelyingPartyConfigurationBuilder $b) => $b->idTokenSigningAlgorithm(SignatureAlgorithm::PS256));

        $report = $provider->relyingParty($configuration)->assessSecurity();

        self::assertSame(SecurityRating::Excellent, $report->findingsFor('openid_connect.id_token_signing_algorithm')[0]?->rating);
    }
}
