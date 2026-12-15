<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Security;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Security\AssessmentSubject;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\SecurityRating;
use Sritterkh\OpenIdConnect\Configuration\IdTokenDecryption;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfigurationBuilder;
use Sritterkh\OpenIdConnect\Security\OpenIdConnectSecurityCheck;
use Sritterkh\OpenIdConnect\Tests\Fixtures\TestProvider;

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
