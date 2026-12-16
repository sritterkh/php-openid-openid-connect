<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Registration;

use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Dpop\Dpop;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;

/**
 * Client metadata for dynamic registration (OpenID Connect Dynamic Client Registration 1.0, section 2), derived from
 * a relying party configuration, for {@see \Sritterkh\OAuth\Registration\ClientRegistration::register()}.
 *
 * ```php
 * $metadata = RegistrationMetadata::fromConfiguration($configuration, $rp->publicJwks(), [
 *     'client_name' => 'Website',
 *     'backchannel_logout_uri' => 'https://www.example.com/oidc/backchannel-logout',
 * ]);
 * ```
 */
final class RegistrationMetadata
{
    private function __construct() {}

    /**
     * @param array{keys?: list<array<string, mixed>>}|array<string, mixed>|null $publicJwks public keys for private_key_jwt
     * @param array<string, mixed>                                              $extra      further metadata, overriding derived values
     *
     * @return array<string, mixed>
     */
    public static function fromConfiguration(RelyingPartyConfiguration $configuration, ?array $publicJwks = null, array $extra = []): array
    {
        $client = $configuration->client;
        $options = $configuration->extension->options;
        $grantTypes = ['authorization_code'];
        if (\in_array('offline_access', $client->scopes, true)) {
            $grantTypes[] = 'refresh_token';
        }

        $metadata = [
            'application_type' => 'web',
            'redirect_uris' => $client->redirectUris,
            'response_types' => ['code'],
            'grant_types' => $grantTypes,
            'token_endpoint_auth_method' => self::authenticationMethod($configuration),
        ];
        if ($options->postLogoutRedirectUris !== []) {
            $metadata['post_logout_redirect_uris'] = $options->postLogoutRedirectUris;
        }
        if ($options->idTokenSigningAlgorithm !== null) {
            $metadata['id_token_signed_response_alg'] = $options->idTokenSigningAlgorithm->value;
        }
        if ($options->requireAuthTime) {
            $metadata['require_auth_time'] = true;
        }
        if ($options->defaultMaxAge !== null) {
            $metadata['default_max_age'] = $options->defaultMaxAge;
        }
        foreach ($configuration->client->extensions as $extension) {
            if ($extension instanceof Dpop && $extension->required) {
                $metadata['dpop_bound_access_tokens'] = true; // RFC 9449, section 5.2
            }
            if ($extension instanceof Mtls) {
                $metadata['tls_client_certificate_bound_access_tokens'] = true; // RFC 8705, section 3.4
            }
            if ($extension instanceof Jar && ($extension->unsigned || $extension->algorithm !== null)) {
                // OpenID Connect Dynamic Client Registration 1.0, section 2.
                $metadata['request_object_signing_alg'] = $extension->unsigned ? 'none' : $extension->algorithm?->value;
            }
        }
        if ($publicJwks !== null && ($publicJwks['keys'] ?? []) !== []) {
            $metadata['jwks'] = $publicJwks;
        }

        return $extra + $metadata;
    }

    /**
     * The strongest method the credentials allow: a key means private_key_jwt.
     */
    private static function authenticationMethod(RelyingPartyConfiguration $configuration): string
    {
        $authentication = $configuration->client->authentication;
        if ($authentication instanceof AutomaticClientAuthentication) {
            return $authentication->key() !== null ? ClientAuthenticationMethod::PrivateKeyJwt->value : ClientAuthenticationMethod::ClientSecretBasic->value;
        }
        $methods = $authentication->methods();

        return ($methods[0] ?? ClientAuthenticationMethod::None)->value;
    }
}
