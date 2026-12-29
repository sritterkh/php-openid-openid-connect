<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Configuration;

use InvalidArgumentException;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;

/**
 * OpenID Connect specific settings of a relying party.
 */
final class OpenIdConnectOptions
{
    /**
     * @param list<string>             $trustedAudiences          audiences besides the client that ID tokens may contain
     * @param bool                     $requireAuthTime           "auth_time" must be present in every ID token
     * @param int|null                 $defaultMaxAge             "max_age" sent with every request unless set explicitly
     * @param SignatureAlgorithm|null  $idTokenSigningAlgorithm   the registered "id_token_signed_response_alg", if any
     * @param bool                     $offlineAccessRequiresConsent adds prompt=consent with offline_access (Core, section 11)
     * @param bool                     $fetchUserInfo             fetch claims from the UserInfo endpoint after login
     * @param list<string>             $postLogoutRedirectUris    registered "post_logout_redirect_uris" (RP-initiated logout)
     * @param bool                     $accessTokenClaims         read the claims of JWT access tokens (RFC 9068) after login, see
     *                                                            {@see \Sritterkh\OpenIdConnect\AuthenticationResult::claimsFrom()}
     */
    public function __construct(
        public readonly array $trustedAudiences = [],
        public readonly bool $requireAuthTime = false,
        public readonly ?int $defaultMaxAge = null,
        public readonly ?SignatureAlgorithm $idTokenSigningAlgorithm = null,
        public readonly ?IdTokenDecryption $idTokenDecryption = null,
        public readonly bool $offlineAccessRequiresConsent = true,
        public readonly bool $fetchUserInfo = true,
        public readonly array $postLogoutRedirectUris = [],
        public readonly bool $accessTokenClaims = false,
    ) {
        if ($defaultMaxAge !== null && $defaultMaxAge < 0) {
            throw new InvalidArgumentException('The default max_age must not be negative.');
        }
    }
}
