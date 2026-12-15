<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Login;

use Sritterkh\OpenIdConnect\Request\AuthenticationRequest;

/**
 * A login initiated by the provider or a third party (OpenID Connect Core 1.0, section 4).
 */
final class InitiatedLogin
{
    public function __construct(
        public readonly ?string $loginHint,
        public readonly ?string $targetLinkUri,
    ) {}

    /**
     * The authentication request to start; store {@see $targetLinkUri} to redirect there after the login.
     */
    public function authenticationRequest(): AuthenticationRequest
    {
        $request = new AuthenticationRequest();

        return $this->loginHint === null ? $request : $request->withLoginHint($this->loginHint);
    }
}
