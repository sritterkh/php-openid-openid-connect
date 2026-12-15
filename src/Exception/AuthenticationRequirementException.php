<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Exception;

use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\SecurityValidationException;

/**
 * The authentication does not meet what was requested: the required authentication context class ("acr") was not
 * achieved, or the authentication is older than "max_age". Integrations typically ask the user to authenticate again.
 */
final class AuthenticationRequirementException extends SecurityValidationException
{
    /**
     * @param array<string, scalar|null> $context
     */
    public static function because(string $reason, array $context = []): self
    {
        return new self('The authentication requirements are not met: ' . $reason, ErrorCode::AuthenticationRequirementNotMet, $context);
    }

    public function isUserFacing(): bool
    {
        return true;
    }

    public function publicMessage(): string
    {
        return 'A stronger or more recent sign-in is required. Please sign in again.';
    }
}
