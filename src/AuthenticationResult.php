<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect;

use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Token\TokenSet;
use Sritterkh\OpenIdConnect\Claims\Claims;
use Sritterkh\OpenIdConnect\Claims\ClaimSource;
use Sritterkh\OpenIdConnect\IdToken\IdToken;
use Sritterkh\OpenIdConnect\Session\SessionBinding;
use Sritterkh\OpenIdConnect\UserInfo\UserInfo;

/**
 * The outcome of a successful authentication.
 */
final class AuthenticationResult
{
    /**
     * @param array<string, mixed>|null $accessTokenClaims the validated claims of a JWT access token (RFC 9068); null if
     *                                                     reading them is disabled or the access token is not a JWT
     */
    public function __construct(
        public readonly IdToken $idToken,
        public readonly TokenSet $tokens,
        public readonly ?AuthorizationTransaction $transaction = null,
        public readonly ?UserInfo $userInfo = null,
        public readonly ?string $sessionState = null,
        public readonly ?array $accessTokenClaims = null,
    ) {}

    /**
     * The end-user claims of ID token and UserInfo response combined.
     */
    public function claims(): Claims
    {
        return Claims::merge($this->idToken->claims, $this->userInfo === null ? [] : $this->userInfo->claims);
    }

    /**
     * The claims of one source as they are, including protocol claims such as "iss" or "aud". Claims of the access
     * token are only available with the option "access_token_claims" and a JWT access token.
     *
     * @return array<string, mixed>
     */
    public function claimsFrom(ClaimSource $source): array
    {
        return match ($source) {
            ClaimSource::IdToken => $this->idToken->claims,
            ClaimSource::UserInfo => $this->userInfo === null ? [] : $this->userInfo->claims,
            ClaimSource::AccessToken => $this->accessTokenClaims ?? [],
        };
    }

    public function subject(): string
    {
        return $this->idToken->subject();
    }

    public function sessionBinding(): SessionBinding
    {
        return SessionBinding::fromIdToken($this->idToken);
    }
}
