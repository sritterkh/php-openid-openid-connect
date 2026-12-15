<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Configuration;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OpenIdConnect\Configuration\IdTokenDecryption;
use Sritterkh\OpenIdConnect\Configuration\OpenIdConnectOptions;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfigurationBuilder;
use Sritterkh\OpenIdConnect\OpenIdConnectExtension;

#[CoversClass(RelyingPartyConfiguration::class)]
#[CoversClass(RelyingPartyConfigurationBuilder::class)]
#[CoversClass(OpenIdConnectOptions::class)]
#[CoversClass(IdTokenDecryption::class)]
#[CoversClass(OpenIdConnectExtension::class)]
final class RelyingPartyConfigurationTest extends TestCase
{
    #[Test]
    public function theBuilderEnablesOpenIdConnect(): void
    {
        $decryption = new IdTokenDecryption(KeyReference::file('/k.pem'));
        $configuration = RelyingPartyConfiguration::builder('rp')
            ->issuer('https://op.example')
            ->metadataCacheTtl(60)
            ->clientId('c')
            ->redirectUri('https://rp.example/cb')
            ->scopes('profile', 'openid')
            ->profile(Profiles::oauth21())
            ->setting(Setting::MaxClockSkew, 30)
            ->trustedAudiences('api')
            ->requireAuthTime()
            ->defaultMaxAge(3600)
            ->idTokenSigningAlgorithm(SignatureAlgorithm::ES256)
            ->idTokenDecryption($decryption)
            ->offlineAccessRequiresConsent(false)
            ->fetchUserInfo(false)
            ->build();

        $options = $configuration->extension->options;
        self::assertSame(DiscoveryMode::OpenIdConnect, $configuration->client->discoveryMode);
        self::assertSame(['openid', 'profile'], $configuration->client->scopes);
        self::assertSame(60, $configuration->client->metadataCacheTtl);
        self::assertSame(['api'], $options->trustedAudiences);
        self::assertTrue($options->requireAuthTime);
        self::assertSame(3600, $options->defaultMaxAge);
        self::assertSame(SignatureAlgorithm::ES256, $options->idTokenSigningAlgorithm);
        self::assertSame($decryption, $options->idTokenDecryption);
        self::assertFalse($options->offlineAccessRequiresConsent);
        self::assertFalse($options->fetchUserInfo);
        self::assertSame(OpenIdConnectExtension::KEY, $configuration->extension->key());
    }

    #[Test]
    public function arraysConfigureOpenIdConnect(): void
    {
        $configuration = RelyingPartyConfiguration::fromArray('rp', [
            'issuer' => 'https://op.example',
            'client' => ['id' => 'c'],
            'scopes' => 'profile email',
            'openid_connect' => [
                'trusted_audiences' => ['api'],
                'require_auth_time' => true,
                'default_max_age' => 600,
                'id_token_signing_algorithm' => 'PS256',
                'id_token_decryption' => ['key' => 'file:///k.pem', 'key_passphrase' => 'env://P', 'algorithms' => ['ECDH-ES'], 'content_algorithms' => ['A128GCM']],
                'offline_access_requires_consent' => false,
                'fetch_userinfo' => false,
            ],
        ]);

        $options = $configuration->extension->options;
        self::assertSame(DiscoveryMode::OpenIdConnect, $configuration->client->discoveryMode);
        self::assertSame(['openid', 'profile', 'email'], $configuration->client->scopes);
        self::assertSame(600, $options->defaultMaxAge);
        self::assertSame(SignatureAlgorithm::PS256, $options->idTokenSigningAlgorithm);
        self::assertSame([KeyEncryptionAlgorithm::EcdhEs], $options->idTokenDecryption?->algorithms);
        self::assertSame([ContentEncryptionAlgorithm::A128Gcm], $options->idTokenDecryption->contentAlgorithms);
        self::assertSame('env://P', $options->idTokenDecryption->keys->passphrase?->describe());
    }

    #[Test]
    public function decryptionDefaultsApplyPerList(): void
    {
        $onlyKeys = RelyingPartyConfiguration::fromArray('rp', ['issuer' => 'https://op.example', 'client' => ['id' => 'c'], 'openid_connect' => ['id_token_decryption' => ['key' => 'env://K', 'algorithms' => ['RSA-OAEP-256']]]]);
        $onlyContent = RelyingPartyConfiguration::fromArray('rp', ['issuer' => 'https://op.example', 'client' => ['id' => 'c'], 'openid_connect' => ['id_token_decryption' => ['key' => 'env://K', 'content_algorithms' => ['A256GCM']]]]);
        $defaults = RelyingPartyConfiguration::fromArray('rp', ['issuer' => 'https://op.example', 'client' => ['id' => 'c'], 'openid_connect' => ['id_token_decryption' => ['key' => 'env://K']]]);

        self::assertSame([KeyEncryptionAlgorithm::RsaOaep256], $onlyKeys->extension->options->idTokenDecryption?->algorithms);
        self::assertSame([ContentEncryptionAlgorithm::A256Gcm], $onlyContent->extension->options->idTokenDecryption?->contentAlgorithms);
        self::assertCount(3, $defaults->extension->options->idTokenDecryption->algorithms ?? []);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidOptions(): iterable
    {
        yield 'not an object' => [['openid_connect' => ['a', 'b']], '"openid_connect" of the client "rp" must be an object'];
        yield 'unknown key' => [['openid_connect' => ['max_age' => 5]], 'unknown keys: max_age'];
        yield 'trusted audiences' => [['openid_connect' => ['trusted_audiences' => 'api']], 'trusted_audiences" must be a list'];
        yield 'max age' => [['openid_connect' => ['default_max_age' => -1]], 'default_max_age" must be a non-negative integer'];
        yield 'algorithm' => [['openid_connect' => ['id_token_signing_algorithm' => 'none']], 'not a supported algorithm'];
        yield 'flag' => [['openid_connect' => ['fetch_userinfo' => 'yes']], 'fetch_userinfo" must be a boolean'];
        yield 'decryption without key' => [['openid_connect' => ['id_token_decryption' => []]], 'must be an object with a "key"'];
        yield 'empty algorithms' => [['openid_connect' => ['id_token_decryption' => ['key' => 'env://K', 'algorithms' => []]]], 'algorithms" must be a non-empty list'];
        yield 'unknown algorithm' => [['openid_connect' => ['id_token_decryption' => ['key' => 'env://K', 'content_algorithms' => ['A256CTR']]]], 'contains an unsupported algorithm'];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('invalidOptions')]
    public function invalidOptionsAreRejected(array $config, string $message): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage($message);

        RelyingPartyConfiguration::fromArray('rp', $config + ['issuer' => 'https://op.example', 'client' => ['id' => 'c']]);
    }

    #[Test]
    public function aClientWithoutTheExtensionIsRejected(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('does not have the OpenID Connect extension');

        RelyingPartyConfiguration::fromClientConfiguration(ClientConfiguration::builder('c')->issuer('https://op.example')->clientId('c')->build());
    }

    #[Test]
    public function theRegisteredAlgorithmMustBeAllowedByTheProfiles(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('"HS256" is not allowed');

        RelyingPartyConfiguration::builder('rp')->issuer('https://op.example')->clientId('c')->idTokenSigningAlgorithm(SignatureAlgorithm::HS256)->build();
    }

    #[Test]
    public function optionsAreValidated(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new OpenIdConnectOptions(defaultMaxAge: -1);
    }

    #[Test]
    public function decryptionNeedsAlgorithms(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new IdTokenDecryption(KeyReference::file('/k'), []);
    }
}
