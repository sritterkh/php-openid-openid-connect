<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Registration;

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientSecretPost;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\ClientAuth\TlsClientAuthentication;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Dpop\Dpop;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Grant\AuthorizationCode\ArrayTransactionStore;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OAuth\Registration\ClientRegistration;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Sritterkh\OAuthTestKit\TestEnvironment;
use Sritterkh\OpenIdConnect\Configuration\OpenIdConnectOptions;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Sritterkh\OpenIdConnect\Registration\RegistrationMetadata;
use Sritterkh\OpenIdConnect\RelyingParty;

#[CoversClass(RegistrationMetadata::class)]
#[CoversClass(OpenIdConnectOptions::class)]
#[CoversClass(RelyingPartyConfiguration::class)]
final class RegistrationTest extends TestCase
{
    private const REDIRECT_URI = 'https://rp.test/callback';

    #[Test]
    public function aRelyingPartyRegistersItselfAndLogsUsersIn(): void
    {
        $provider = new FakeOpenIdProvider()->requireRegistrationToken('initial')->addUser('alice');
        $test = new TestEnvironment($provider, $provider->clock);
        $template = $this->configuration('placeholder', new AutomaticClientAuthentication(SecretReference::plain('placeholder-secret-with-more-than-32-bytes')));

        $metadata = RegistrationMetadata::fromConfiguration($template, null, ['client_name' => 'Website', 'backchannel_logout_uri' => 'https://rp.test/bcl']);
        self::assertSame([
            'client_name' => 'Website',
            'backchannel_logout_uri' => 'https://rp.test/bcl',
            'application_type' => 'web',
            'redirect_uris' => [self::REDIRECT_URI],
            'response_types' => ['code'],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'token_endpoint_auth_method' => 'client_secret_basic',
            'post_logout_redirect_uris' => ['https://rp.test/logged-out'],
            'id_token_signed_response_alg' => 'ES256',
            'require_auth_time' => true,
            'default_max_age' => 3600,
        ], $metadata);

        $registered = ClientRegistration::forIssuer('https://op.test', $test->environment)->register($metadata, 'initial');
        self::assertIsString($registered->clientSecret);

        $rp = RelyingParty::create($this->configuration($registered->clientId, new AutomaticClientAuthentication(SecretReference::plain($registered->clientSecret))), $test->environment);
        $session = [];
        $redirect = $rp->authorize();
        new ArrayTransactionStore($session)->save($redirect->transaction);
        $callback = $provider->authorize($redirect->url);
        parse_str((string) parse_url($callback, \PHP_URL_QUERY), $query);
        $result = $rp->handleCallback(new ServerRequest('GET', $callback)->withQueryParams($query), new ArrayTransactionStore($session));

        self::assertSame('alice', $result->subject());
        self::assertNotNull($provider->endSession($rp->logout()->start(new \Sritterkh\OpenIdConnect\Logout\LogoutRequest($result->idToken->raw, 'https://rp.test/logged-out'))->url));
    }

    #[Test]
    public function keysAndExplicitMethodsShapeTheMetadata(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'k1');
        $jwks = ['keys' => [$key->toPublic()->toArray()]];

        $withKey = RegistrationMetadata::fromConfiguration($this->configuration('c', new AutomaticClientAuthentication(null, KeyReference::inline((string) json_encode($key->toArray())))), $jwks);
        self::assertSame('private_key_jwt', $withKey['token_endpoint_auth_method']);
        self::assertSame($jwks, $withKey['jwks']);

        $post = RegistrationMetadata::fromConfiguration($this->minimal(new ClientSecretPost(SecretReference::plain('a-secret-with-more-than-32-bytes-0123'))), ['keys' => []]);
        self::assertSame('client_secret_post', $post['token_endpoint_auth_method']);
        self::assertArrayNotHasKey('jwks', $post);
        self::assertSame(['authorization_code'], $post['grant_types']);
        self::assertArrayNotHasKey('post_logout_redirect_uris', $post);

        self::assertSame('none', RegistrationMetadata::fromConfiguration($this->minimal(new NoClientAuthentication()))['token_endpoint_auth_method']);
    }

    /**
     * OpenID Connect Dynamic Client Registration 1.0, section 2: "request_object_signing_alg".
     */
    #[Test]
    public function requestObjectAlgorithmsAreRegistered(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::PS256, 'jar');
        $reference = KeyReference::inline((string) json_encode($key->toArray()));
        $secret = new ClientSecretPost(SecretReference::plain('a-secret-with-more-than-32-bytes-0123'));

        $fixed = RelyingPartyConfiguration::builder('website')->issuer('https://op.test')->clientId('c')->clientAuthentication($secret)
            ->redirectUri(self::REDIRECT_URI)->enable(Jar::byValue($reference, SignatureAlgorithm::PS256))->build();
        self::assertSame('PS256', RegistrationMetadata::fromConfiguration($fixed)['request_object_signing_alg']);

        $unsigned = RelyingPartyConfiguration::builder('website')->issuer('https://op.test')->clientId('c')->clientAuthentication(new NoClientAuthentication())
            ->redirectUri(self::REDIRECT_URI)->enable(Jar::unsigned())->build();
        self::assertSame('none', RegistrationMetadata::fromConfiguration($unsigned)['request_object_signing_alg']);

        $negotiated = RelyingPartyConfiguration::builder('website')->issuer('https://op.test')->clientId('c')->clientAuthentication($secret)
            ->redirectUri(self::REDIRECT_URI)->enable(Jar::byValue())->build();
        self::assertArrayNotHasKey('request_object_signing_alg', RegistrationMetadata::fromConfiguration($negotiated));

        $rp = RelyingParty::create($fixed, new TestEnvironment(new FakeOpenIdProvider())->environment);
        self::assertSame(['jar'], array_map(static fn(array $jwk): mixed => $jwk['kid'] ?? null, $rp->publicJwks()['keys']));
        self::assertArrayNotHasKey('d', $rp->publicJwks()['keys'][0] ?? []);
    }

    #[Test]
    public function senderConstrainedTokensAreRequested(): void
    {
        $configuration = RelyingPartyConfiguration::builder('website')->issuer('https://op.test')->clientId('c')
            ->clientAuthentication(new TlsClientAuthentication())->redirectUri(self::REDIRECT_URI)
            ->enable(Mtls::withClient(new FakeOpenIdProvider()), Dpop::create())->build();

        $metadata = RegistrationMetadata::fromConfiguration($configuration);

        self::assertSame('tls_client_auth', $metadata['token_endpoint_auth_method']);
        self::assertTrue($metadata['tls_client_certificate_bound_access_tokens']);
        self::assertTrue($metadata['dpop_bound_access_tokens']);
        $optional = RelyingPartyConfiguration::builder('website')->issuer('https://op.test')->clientId('c')
            ->clientAuthentication(new NoClientAuthentication())->redirectUri(self::REDIRECT_URI)->enable(Dpop::optional())->build();
        self::assertArrayNotHasKey('dpop_bound_access_tokens', RegistrationMetadata::fromConfiguration($optional));
    }

    #[Test]
    public function postLogoutRedirectUrisAreConfiguredInArrays(): void
    {
        $configuration = RelyingPartyConfiguration::fromArray('website', [
            'issuer' => 'https://op.test',
            'client' => ['id' => 'website'],
            'redirect_uris' => [self::REDIRECT_URI],
            'openid_connect' => ['post_logout_redirect_uris' => ['https://rp.test/logged-out']],
        ]);
        self::assertSame(['https://rp.test/logged-out'], $configuration->extension->options->postLogoutRedirectUris);

        $this->expectException(ConfigurationException::class);
        RelyingPartyConfiguration::fromArray('website', [
            'issuer' => 'https://op.test',
            'client' => ['id' => 'website'],
            'openid_connect' => ['post_logout_redirect_uris' => 'https://rp.test/logged-out'],
        ]);
    }

    private function configuration(string $clientId, AutomaticClientAuthentication $authentication): RelyingPartyConfiguration
    {
        return RelyingPartyConfiguration::builder('website')
            ->issuer('https://op.test')
            ->clientId($clientId)
            ->clientAuthentication($authentication)
            ->redirectUri(self::REDIRECT_URI)
            ->scopes('offline_access')
            ->postLogoutRedirectUri('https://rp.test/logged-out')
            ->idTokenSigningAlgorithm(SignatureAlgorithm::ES256)
            ->requireAuthTime(true)
            ->defaultMaxAge(3600)
            ->offlineAccessRequiresConsent(false)
            ->build();
    }

    private function minimal(\Sritterkh\OAuth\ClientAuth\ClientAuthentication $authentication): RelyingPartyConfiguration
    {
        return RelyingPartyConfiguration::builder('website')->issuer('https://op.test')->clientId('c')->clientAuthentication($authentication)->redirectUri(self::REDIRECT_URI)->build();
    }
}
