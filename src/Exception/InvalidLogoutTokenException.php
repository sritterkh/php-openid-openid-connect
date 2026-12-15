<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Exception;

use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\SecurityValidationException;
use Throwable;

/**
 * A back-channel logout token failed validation (OpenID Connect Back-Channel Logout 1.0, section 2.6). Respond with
 * HTTP 400 and do not log anybody out.
 */
final class InvalidLogoutTokenException extends SecurityValidationException
{
    public static function because(string $reason, ?Throwable $previous = null): self
    {
        return new self('The logout token is invalid: ' . $reason, ErrorCode::InvalidLogoutToken, ['reason' => $reason], $previous);
    }
}
