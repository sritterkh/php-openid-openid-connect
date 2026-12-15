<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Logout;

/**
 * Where to send the user for logout at the provider, and the state to keep until the user returns.
 */
final class LogoutRedirect
{
    public function __construct(
        public readonly string $url,
        public readonly ?string $state,
    ) {}
}
