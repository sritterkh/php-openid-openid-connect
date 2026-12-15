<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect;

use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Token\TokenSet;
use Sritterkh\OpenIdConnect\Claims\Claims;
use Sritterkh\OpenIdConnect\IdToken\IdToken;
use Sritterkh\OpenIdConnect\Session\SessionBinding;
use Sritterkh\OpenIdConnect\UserInfo\UserInfo;

/**
 * The outcome of a successful authentication.
 */
final class AuthenticationResult
{
    public function __construct(
        public readonly IdToken $idToken,
        public readonly TokenSet $tokens,
        public readonly ?AuthorizationTransaction $transaction = null,
        public readonly ?UserInfo $userInfo = null,
        public readonly ?string $sessionState = null,
    ) {}

    /**
     * The end-user claims of ID token and UserInfo response combined.
     */
    public function claims(): Claims
    {
        return Claims::merge($this->idToken->claims, $this->userInfo === null ? [] : $this->userInfo->claims);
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
