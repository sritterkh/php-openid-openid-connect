<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect;

use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Authwerk\OAuth\Token\TokenSet;
use Authwerk\OpenIdConnect\IdToken\IdToken;
use Authwerk\OpenIdConnect\Session\SessionBinding;

/**
 * The outcome of a successful authentication.
 */
final class AuthenticationResult
{
    public function __construct(
        public readonly IdToken $idToken,
        public readonly TokenSet $tokens,
        public readonly ?AuthorizationTransaction $transaction = null,
    ) {}

    public function subject(): string
    {
        return $this->idToken->subject();
    }

    public function sessionBinding(): SessionBinding
    {
        return SessionBinding::fromIdToken($this->idToken);
    }
}
