<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Security;

use Sritterkh\OAuth\Security\AssessmentSubject;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\SecurityCheck;
use Sritterkh\OAuth\Security\SecurityRanking;
use Sritterkh\OAuth\Security\SecurityRating;
use Sritterkh\OpenIdConnect\Discovery\ProviderMetadata;
use Sritterkh\OpenIdConnect\OpenIdConnectExtension;

/**
 * OpenID Connect specific findings for the {@see \Sritterkh\OAuth\Security\SecurityScorer}.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class OpenIdConnectSecurityCheck implements SecurityCheck
{
    public function assess(AssessmentSubject $subject): iterable
    {
        $extension = $subject->configuration->extension(OpenIdConnectExtension::KEY);
        if (!$extension instanceof OpenIdConnectExtension) {
            return;
        }
        $options = $extension->options;

        if ($options->idTokenSigningAlgorithm !== null) {
            yield new Finding(
                'id_token.algorithm_pinned',
                SecurityRating::fromScore(SecurityRanking::signatureAlgorithm($options->idTokenSigningAlgorithm)),
                'openid_connect.id_token_signing_algorithm',
                \sprintf('ID tokens are only accepted when signed with the registered algorithm %s.', $options->idTokenSigningAlgorithm->value),
                parameters: [$options->idTokenSigningAlgorithm->value],
            );
        }

        if ($options->trustedAudiences !== []) {
            yield new Finding(
                'id_token.additional_audiences',
                SecurityRating::Acceptable,
                'openid_connect.trusted_audiences',
                \sprintf('ID tokens may also be addressed to %s.', implode(', ', $options->trustedAudiences)),
                'Only trust additional audiences that are part of the same application.',
                'OpenID Connect Core 1.0, section 3.1.3.7',
                [implode(', ', $options->trustedAudiences)],
            );
        }

        if ($options->idTokenDecryption !== null) {
            yield new Finding('id_token.encrypted', SecurityRating::Excellent, 'openid_connect.id_token_decryption', 'ID tokens must be encrypted to the client.');
        }

        if ($subject->metadata !== null) {
            $provider = ProviderMetadata::fromMetadata($subject->metadata);
            if ($provider->userInfoSigningAlgValuesSupported() !== null && $options->fetchUserInfo) {
                yield new Finding(
                    'userinfo.signing_available',
                    SecurityRating::Good,
                    'openid_connect.fetch_userinfo',
                    'The provider can sign UserInfo responses.',
                    'Register a signed UserInfo response ("userinfo_signed_response_alg") to protect the claims end to end.',
                    'OpenID Connect Core 1.0, section 5.3.2',
                );
            }
        }
    }
}
