<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect;

use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestBuilder;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestContributor;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OpenIdConnect\Claims\ClaimsRequest;

/**
 * Makes an authorization request an OpenID Connect authentication request (Core 1.0, section 3.1.2.1).
 *
 * @internal
 */
final class AuthenticationRequestContributor implements AuthorizationRequestContributor
{
    public const NONCE = 'oidc_nonce';
    public const MAX_AGE = 'oidc_max_age';
    public const REQUIRED_ACR = 'oidc_required_acr';

    public function __construct(private readonly OpenIdConnectState $state) {}

    public function contributeToAuthorizationRequest(AuthorizationRequestBuilder $request): void
    {
        $provider = $this->state->providerMetadata();
        $options = $this->state->options;

        $scopes = array_values(array_filter(explode(' ', $request->get('scope') ?? ''), static fn(string $scope): bool => $scope !== ''));
        if (!\in_array('openid', $scopes, true)) {
            array_unshift($scopes, 'openid');
        }
        $request->set('scope', implode(' ', $scopes));

        $prompt = array_values(array_filter(explode(' ', $request->get('prompt') ?? ''), static fn(string $value): bool => $value !== ''));
        if ($options->offlineAccessRequiresConsent && \in_array('offline_access', $scopes, true) && !\in_array('consent', $prompt, true) && !\in_array('none', $prompt, true)) {
            $prompt[] = 'consent';
        }
        if (\in_array('create', $prompt, true) && !\in_array('create', $provider->promptValuesSupported() ?? [], true)) {
            throw new ProviderIncompatibleException($provider->issuer(), [new Violation('openid-connect', 'The provider does not support prompt=create (user registration).')]);
        }
        if ($prompt !== []) {
            $request->set('prompt', implode(' ', $prompt));
        }

        $claims = $request->get('claims');
        if ($claims !== null && !$provider->claimsParameterSupported()) {
            throw new ProviderIncompatibleException($provider->issuer(), [new Violation('openid-connect', 'The provider does not support the "claims" parameter.')]);
        }
        $requiredAcr = ClaimsRequest::requiredAcrFromJson($claims);
        if ($requiredAcr !== []) {
            $request->setTransactionData(self::REQUIRED_ACR, implode(' ', $requiredAcr));
        }

        $maxAge = $request->get('max_age') ?? ($options->defaultMaxAge === null ? null : (string) $options->defaultMaxAge);
        if ($maxAge !== null) {
            $request->set('max_age', $maxAge);
            $request->setTransactionData(self::MAX_AGE, (int) $maxAge);
        }

        $nonce = Base64Url::encode(random_bytes(32));
        $request->set('nonce', $nonce);
        $request->setTransactionData(self::NONCE, $nonce);
    }
}
