<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Fixtures;

use Closure;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuthTestKit\Http\RoutingHttpClient;
use Sritterkh\OAuthTestKit\TestEnvironment;
use Sritterkh\OAuthTestKit\Token\TokenFactory;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfigurationBuilder;
use Sritterkh\OpenIdConnect\RelyingParty;

/**
 * A provider described by static metadata, with JWKS served by a routing HTTP client.
 */
final class TestProvider
{
    public const ISSUER = 'https://op.example';
    public const CLIENT_ID = 'rp-1';
    public const SECRET = 'a-client-secret-that-is-at-least-32-bytes-long';
    public const REDIRECT_URI = 'https://rp.example/callback';

    public readonly RoutingHttpClient $http;
    public readonly TestEnvironment $test;
    public readonly TokenFactory $tokens;

    public function __construct()
    {
        $this->http = new RoutingHttpClient();
        $this->test = new TestEnvironment($this->http);
        $this->tokens = new TokenFactory();
        $this->http->respond('GET', self::ISSUER . '/jwks', 200, $this->tokens->publicKeys()->toArray());
        $this->http->respond('GET', self::ISSUER . '/userinfo', 200, ['sub' => 'user-123', 'name' => 'Alice Example', 'email' => 'alice@example.org', 'email_verified' => true]);
    }

    /**
     * @param array<string, mixed> $overrides null removes a member
     *
     * @return array<string, mixed>
     */
    public static function metadata(array $overrides = []): array
    {
        return array_filter($overrides + [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::ISSUER . '/authorize',
            'token_endpoint' => self::ISSUER . '/token',
            'userinfo_endpoint' => self::ISSUER . '/userinfo',
            'jwks_uri' => self::ISSUER . '/jwks',
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['ES256', 'RS256', 'PS256', 'HS256'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'private_key_jwt'],
            'code_challenge_methods_supported' => ['S256'],
            'claims_parameter_supported' => true,
            'prompt_values_supported' => ['none', 'login', 'consent', 'select_account', 'create'],
        ], static fn(mixed $value): bool => $value !== null);
    }

    /**
     * @param array<string, mixed>                                 $metadata
     * @param (Closure(RelyingPartyConfigurationBuilder): mixed)|null $customize
     */
    public static function configuration(array $metadata = [], ?Closure $customize = null): RelyingPartyConfiguration
    {
        $builder = RelyingPartyConfiguration::builder('rp')
            ->metadata(AuthorizationServerMetadata::fromArray(self::metadata($metadata)))
            ->clientId(self::CLIENT_ID)
            ->clientAuthentication(new ClientSecretBasic(SecretReference::plain(self::SECRET)))
            ->redirectUri(self::REDIRECT_URI)
            ->scopes('profile', 'email');

        if ($customize !== null) {
            $customize($builder);
        }

        return $builder->build();
    }

    public function relyingParty(?RelyingPartyConfiguration $configuration = null): RelyingParty
    {
        return RelyingParty::create($configuration ?? self::configuration(), $this->test->environment);
    }

    /**
     * Lets the token endpoint answer with an ID token built from the transaction's nonce.
     *
     * @param array<string, mixed> $idTokenClaims overrides of the standard claims
     * @param array<string, mixed> $response      overrides of the token response
     */
    public function tokenEndpointReturns(string $nonce, array $idTokenClaims = [], array $response = []): void
    {
        $now = $this->test->clock->now();
        $claims = TokenFactory::idTokenClaims(self::ISSUER, self::CLIENT_ID, $now, $idTokenClaims + ['nonce' => $nonce, 'at_hash' => TokenFactory::accessTokenHash('at-1')]);

        $this->http->respond('POST', self::ISSUER . '/token', 200, $response + [
            'access_token' => 'at-1',
            'token_type' => 'Bearer',
            'expires_in' => 300,
            'refresh_token' => 'rt-1',
            'id_token' => $this->tokens->sign($claims),
        ]);
    }
}
