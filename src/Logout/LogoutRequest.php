<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Logout;

use SensitiveParameter;

/**
 * An RP-initiated logout request (OpenID Connect RP-Initiated Logout 1.0, section 2).
 *
 * ```php
 * $redirect = $rp->logout()->start(new LogoutRequest(idTokenHint: $idToken, postLogoutRedirectUri: 'https://www.example.com/'));
 * $session['logout_state'] = $redirect->state;
 * ```
 */
final class LogoutRequest
{
    /**
     * @param string|null  $idTokenHint           the ID token of the session (recommended: identifies session and client)
     * @param string|null  $postLogoutRedirectUri one of the registered post_logout_redirect_uris
     * @param list<string> $uiLocales
     */
    public function __construct(
        #[SensitiveParameter]
        public readonly ?string $idTokenHint = null,
        public readonly ?string $postLogoutRedirectUri = null,
        public readonly ?string $logoutHint = null,
        public readonly array $uiLocales = [],
    ) {}
}
