<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Configuration;

use BackedEnum;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\ClientAuth\ClientAuthentication;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Profile\SecurityProfile;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OpenIdConnect\OpenIdConnectExtension;

/**
 * Fluent builder for {@see RelyingPartyConfiguration}. Offers all OAuth client options plus OpenID Connect ones.
 */
final class RelyingPartyConfigurationBuilder
{
    private readonly ClientConfigurationBuilder $client;

    /** @var list<string> */
    private array $scopes = ['openid'];

    /** @var list<string> */
    private array $trustedAudiences = [];

    private bool $requireAuthTime = false;
    private ?int $defaultMaxAge = null;
    private ?SignatureAlgorithm $idTokenSigningAlgorithm = null;
    private ?IdTokenDecryption $idTokenDecryption = null;
    private bool $offlineAccessRequiresConsent = true;
    private bool $fetchUserInfo = true;

    private bool $accessTokenClaims = false;

    /** @var list<string> */
    private array $postLogoutRedirectUris = [];

    public function __construct(string $name)
    {
        $this->client = ClientConfiguration::builder($name);
    }

    public function issuer(string $issuer, DiscoveryMode $mode = DiscoveryMode::OpenIdConnect): self
    {
        $this->client->issuer($issuer, $mode);

        return $this;
    }

    public function metadata(AuthorizationServerMetadata $metadata): self
    {
        $this->client->metadata($metadata);

        return $this;
    }

    public function metadataCacheTtl(int $seconds): self
    {
        $this->client->metadataCacheTtl($seconds);

        return $this;
    }

    public function clientId(string $clientId): self
    {
        $this->client->clientId($clientId);

        return $this;
    }

    public function clientAuthentication(ClientAuthentication $authentication): self
    {
        $this->client->clientAuthentication($authentication);

        return $this;
    }

    public function redirectUri(string $redirectUri): self
    {
        $this->client->redirectUri($redirectUri);

        return $this;
    }

    /**
     * Default scopes; "openid" is always included.
     */
    public function scopes(string ...$scopes): self
    {
        $this->scopes = array_values(array_unique(['openid', ...$scopes]));

        return $this;
    }

    public function profile(SecurityProfile ...$profiles): self
    {
        $this->client->profile(...$profiles);

        return $this;
    }

    public function enable(Extension ...$extensions): self
    {
        $this->client->enable(...$extensions);

        return $this;
    }

    /**
     * @param list<string|BackedEnum>|bool|int $value
     */
    public function setting(Setting $setting, array|bool|int $value): self
    {
        $this->client->setting($setting, $value);

        return $this;
    }

    public function trustedAudiences(string ...$audiences): self
    {
        $this->trustedAudiences = array_values($audiences);

        return $this;
    }

    public function requireAuthTime(bool $require = true): self
    {
        $this->requireAuthTime = $require;

        return $this;
    }

    public function defaultMaxAge(?int $seconds): self
    {
        $this->defaultMaxAge = $seconds;

        return $this;
    }

    /**
     * The algorithm registered as "id_token_signed_response_alg"; other algorithms are rejected.
     */
    public function idTokenSigningAlgorithm(SignatureAlgorithm $algorithm): self
    {
        $this->idTokenSigningAlgorithm = $algorithm;

        return $this;
    }

    public function idTokenDecryption(IdTokenDecryption $decryption): self
    {
        $this->idTokenDecryption = $decryption;

        return $this;
    }

    public function offlineAccessRequiresConsent(bool $requires): self
    {
        $this->offlineAccessRequiresConsent = $requires;

        return $this;
    }

    public function fetchUserInfo(bool $fetch): self
    {
        $this->fetchUserInfo = $fetch;

        return $this;
    }

    /**
     * Reads the claims of JWT access tokens (RFC 9068) after login.
     */
    public function accessTokenClaims(bool $read): self
    {
        $this->accessTokenClaims = $read;

        return $this;
    }

    /**
     * A registered "post_logout_redirect_uri" for RP-initiated logout.
     */
    public function postLogoutRedirectUri(string $uri): self
    {
        $this->postLogoutRedirectUris[] = $uri;

        return $this;
    }

    public function build(): RelyingPartyConfiguration
    {
        $extension = new OpenIdConnectExtension(new OpenIdConnectOptions(
            $this->trustedAudiences,
            $this->requireAuthTime,
            $this->defaultMaxAge,
            $this->idTokenSigningAlgorithm,
            $this->idTokenDecryption,
            $this->offlineAccessRequiresConsent,
            $this->fetchUserInfo,
            $this->postLogoutRedirectUris,
            $this->accessTokenClaims,
        ));

        return RelyingPartyConfiguration::fromClientConfiguration(
            $this->client->scopes(...$this->scopes)->enable($extension)->build(),
        );
    }
}
