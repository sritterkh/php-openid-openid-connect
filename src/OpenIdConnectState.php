<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\ClientAuth\AutomaticClientAuthentication;
use Authwerk\OAuth\ClientAuth\ClientSecretBasic;
use Authwerk\OAuth\ClientAuth\ClientSecretJwt;
use Authwerk\OAuth\ClientAuth\ClientSecretPost;
use Authwerk\OAuth\Jwks\KeySetProvider;
use Authwerk\OAuth\Jwks\RemoteKeySetProvider;
use Authwerk\OAuth\Jwks\StaticKeySetProvider;
use Authwerk\OpenIdConnect\Configuration\OpenIdConnectOptions;
use Authwerk\OpenIdConnect\Discovery\ProviderMetadata;
use Authwerk\OpenIdConnect\IdToken\IdToken;
use Authwerk\OpenIdConnect\IdToken\IdTokenExpectations;
use Authwerk\OpenIdConnect\IdToken\IdTokenValidator;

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
