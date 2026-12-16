<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OpenIdConnect\Configuration\OpenIdConnectOptions;
use Sritterkh\OpenIdConnect\Discovery\ProviderMetadata;
use WeakMap;

/**
 * Turns an OAuth client into an OpenID Connect relying party: adds "openid", "nonce", "max_age" and validates ID tokens.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class OpenIdConnectExtension implements Extension
{
    public const KEY = 'openid-connect';

    /** @var WeakMap<ClientContext, OpenIdConnectState> */
    private WeakMap $states;

    public function __construct(public readonly OpenIdConnectOptions $options = new OpenIdConnectOptions())
    {
        $this->states = new WeakMap();
    }

    public function key(): string
    {
        return self::KEY;
    }

    public function checkConfiguration(ClientConfiguration $configuration): array
    {
        $algorithm = $this->options->idTokenSigningAlgorithm;
        if ($algorithm !== null && !\in_array($algorithm, $configuration->policy->tokenSigningAlgorithms(), true)) {
            return [\sprintf('The ID token signing algorithm "%s" is not allowed by the active profiles.', $algorithm->value)];
        }

        return [];
    }

    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
    {
        $violations = ProviderMetadata::violations($metadata);
        if ($violations !== []) {
            return $violations;
        }

        $supported = ProviderMetadata::fromMetadata($metadata)->idTokenSigningAlgValuesSupported();
        $usable = array_filter(
            $configuration->policy->tokenSigningAlgorithms(),
            fn(SignatureAlgorithm $algorithm): bool => \in_array($algorithm->value, $supported, true)
                && ($this->options->idTokenSigningAlgorithm === null || $algorithm === $this->options->idTokenSigningAlgorithm),
        );

        return $usable === []
            ? [\sprintf('The provider signs ID tokens only with algorithms the client does not accept (%s).', implode(', ', $supported))]
            : [];
    }

    public function contributors(ClientContext $context): iterable
    {
        $state = $this->state($context);

        return [new AuthenticationRequestContributor($state), new IdTokenResponseValidator($state)];
    }

    /**
     * The per-client state shared by the contributors and the {@see RelyingParty}.
     */
    public function state(ClientContext $context): OpenIdConnectState
    {
        return $this->states[$context] ??= new OpenIdConnectState($context, $this->options);
    }
}
