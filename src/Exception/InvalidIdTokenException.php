<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Exception;

use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\SecurityValidationException;
use Throwable;

/**
 * The ID token failed validation (OpenID Connect Core 1.0, section 3.1.3.7). The reason is only meant for logs.
 */
final class InvalidIdTokenException extends SecurityValidationException
{
    public static function because(string $reason, ?Throwable $previous = null): self
    {
        return new self('The ID token is invalid: ' . $reason, ErrorCode::InvalidIdToken, ['reason' => $reason], $previous);
    }
}
