<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\ClientSecretPost;
use Sritterkh\OAuth\Jwks\KeySetProvider;
use Sritterkh\OAuth\Jwks\RemoteKeySetProvider;
use Sritterkh\OAuth\Jwks\StaticKeySetProvider;
use Sritterkh\OpenIdConnect\Configuration\OpenIdConnectOptions;
use Sritterkh\OpenIdConnect\Discovery\ProviderMetadata;
use Sritterkh\OpenIdConnect\IdToken\IdToken;
use Sritterkh\OpenIdConnect\IdToken\IdTokenExpectations;
use Sritterkh\OpenIdConnect\IdToken\IdTokenValidator;

/**
 * Per-client OpenID Connect state: provider metadata, provider keys, validation expectations and the ID tokens
 * validated during the current request.
 *
 * @internal
 */
final class OpenIdConnectState
{
    /** @var array<string, IdToken> */
    private array $validated = [];

    private ?KeySetProvider $providerKeys = null;

    public function __construct(
        public readonly ClientContext $context,
        public readonly OpenIdConnectOptions $options,
    ) {}

    public function providerMetadata(): ProviderMetadata
    {
        return ProviderMetadata::fromMetadata($this->context->metadata());
    }

    public function providerKeys(): KeySetProvider
    {
        $jwksUri = $this->providerMetadata()->jwksUri();

        return $this->providerKeys ??= $jwksUri === null
            ? new StaticKeySetProvider(new JwkSet())
            : new RemoteKeySetProvider($jwksUri, $this->context->environment);
    }

    public function idTokenValidator(): IdTokenValidator
    {
        return new IdTokenValidator($this->context->environment->jose, $this->providerKeys());
    }

    /**
     * Expectations every ID token of this client must meet; request-specific values are added by the caller.
     *
     * @param list<string> $requiredAcr
     */
    public function expectations(?string $nonce = null, ?int $maxAge = null, array $requiredAcr = [], ?string $accessToken = null): IdTokenExpectations
    {
        $configuration = $this->context->configuration;
        $supported = $this->providerMetadata()->idTokenSigningAlgValuesSupported();
        $registered = $this->options->idTokenSigningAlgorithm;
        $symmetricKeys = $this->symmetricKeys();

        $algorithms = array_values(array_filter(
            $this->context->negotiated()->tokenSigningAlgorithms,
            static fn(SignatureAlgorithm $algorithm): bool => \in_array($algorithm->value, $supported, true)
                && ($registered === null || $algorithm === $registered)
                && (!$algorithm->isSymmetric() || $symmetricKeys !== null),
        ));

        $decryption = $this->options->idTokenDecryption;

        return new IdTokenExpectations(
            $configuration->issuer,
            $configuration->clientId,
            $this->context->environment->clock->now(),
            $algorithms,
            $configuration->policy->maxClockSkew(),
            $nonce,
            $maxAge,
            $this->options->requireAuthTime,
            $requiredAcr,
            $accessToken,
            $this->options->trustedAudiences,
            $decryption === null ? null : $this->context->environment->keys->keys($decryption->keys),
            $decryption === null ? [] : $decryption->algorithms,
            $decryption === null ? [] : $decryption->contentAlgorithms,
            $symmetricKeys,
        );
    }

    public function remember(IdToken $idToken): void
    {
        $this->validated[$idToken->raw] = $idToken;
    }

    /**
     * The validated ID token for a raw token from the current token response.
     */
    public function validated(string $raw): ?IdToken
    {
        return $this->validated[$raw] ?? null;
    }

    /**
     * The client secret as HMAC key (OpenID Connect Core 1.0, section 10.1), if the client has one.
     */
    private function symmetricKeys(): ?JwkSet
    {
        $authentication = $this->context->configuration->authentication;
        $secret = match (true) {
            $authentication instanceof ClientSecretBasic, $authentication instanceof ClientSecretPost, $authentication instanceof ClientSecretJwt, $authentication instanceof AutomaticClientAuthentication => $authentication->secret(),
            default => null,
        };

        return $secret === null ? null : new JwkSet(Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode($this->context->environment->keys->secret($secret))]));
    }
}
