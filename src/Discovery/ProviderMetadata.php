<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Discovery;

use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * OpenID Provider metadata (OpenID Connect Discovery 1.0, section 3) on top of the OAuth metadata.
 */
final class ProviderMetadata
{
    private const REQUIRED = ['authorization_endpoint', 'jwks_uri', 'response_types_supported', 'subject_types_supported', 'id_token_signing_alg_values_supported'];

    private const STRING_LISTS = [
        'subject_types_supported', 'id_token_signing_alg_values_supported', 'id_token_encryption_alg_values_supported',
        'id_token_encryption_enc_values_supported', 'userinfo_signing_alg_values_supported',
        'userinfo_encryption_alg_values_supported', 'userinfo_encryption_enc_values_supported', 'claims_supported',
        'acr_values_supported', 'prompt_values_supported', 'display_values_supported', 'claim_types_supported',
    ];

    private function __construct(public readonly AuthorizationServerMetadata $metadata) {}

    public static function fromMetadata(AuthorizationServerMetadata $metadata): self
    {
        return new self($metadata);
    }

    /**
     * Violations of the OpenID Connect Discovery requirements; empty if the metadata is valid.
     *
     * @return list<string>
     */
    public static function violations(AuthorizationServerMetadata $metadata): array
    {
        $violations = [];
        foreach (self::REQUIRED as $member) {
            if ($metadata->get($member) === null) {
                $violations[] = \sprintf('The provider metadata lacks the required member "%s".', $member);
            }
        }
        foreach (self::STRING_LISTS as $member) {
            $value = $metadata->get($member);
            if ($value !== null && (!\is_array($value) || !array_is_list($value) || array_filter($value, is_string(...)) !== $value)) {
                $violations[] = \sprintf('The provider metadata member "%s" must be an array of strings.', $member);
            }
        }
        foreach (['userinfo_endpoint', 'end_session_endpoint', 'check_session_iframe'] as $member) {
            if ($metadata->get($member) !== null && !\is_string($metadata->get($member))) {
                $violations[] = \sprintf('The provider metadata member "%s" must be a URL.', $member);
            }
        }
        foreach (['claims_parameter_supported', 'request_parameter_supported', 'request_uri_parameter_supported', 'frontchannel_logout_supported', 'backchannel_logout_supported'] as $member) {
            if ($metadata->get($member) !== null && !\is_bool($metadata->get($member))) {
                $violations[] = \sprintf('The provider metadata member "%s" must be a boolean.', $member);
            }
        }

        return $violations;
    }

    public function issuer(): string
    {
        return $this->metadata->issuer;
    }

    public function userInfoEndpoint(): ?string
    {
        return $this->string('userinfo_endpoint');
    }

    public function endSessionEndpoint(): ?string
    {
        return $this->string('end_session_endpoint');
    }

    public function jwksUri(): ?string
    {
        return $this->metadata->jwksUri();
    }

    /**
     * @return list<string>
     */
    public function idTokenSigningAlgValuesSupported(): array
    {
        return $this->list('id_token_signing_alg_values_supported') ?? [];
    }

    /**
     * @return list<string>|null
     */
    public function userInfoSigningAlgValuesSupported(): ?array
    {
        return $this->list('userinfo_signing_alg_values_supported');
    }

    /**
     * @return list<string>|null
     */
    public function promptValuesSupported(): ?array
    {
        return $this->list('prompt_values_supported');
    }

    /**
     * @return list<string>|null
     */
    public function acrValuesSupported(): ?array
    {
        return $this->list('acr_values_supported');
    }

    /**
     * @return list<string>|null
     */
    public function claimsSupported(): ?array
    {
        return $this->list('claims_supported');
    }

    public function claimsParameterSupported(): bool
    {
        return $this->metadata->get('claims_parameter_supported') === true;
    }

    private function string(string $member): ?string
    {
        $value = $this->metadata->get($member);

        return \is_string($value) ? $value : null;
    }

    /**
     * @return list<string>|null
     */
    private function list(string $member): ?array
    {
        $value = $this->metadata->get($member);
        if (!\is_array($value)) {
            return null;
        }

        return array_values(array_filter($value, is_string(...)));
    }
}
