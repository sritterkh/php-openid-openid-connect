<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Exception;

use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\SecurityValidationException;
use Throwable;

/**
 * The claims of the access token cannot be read: it is not a JWT (RFC 9068) or failed validation. The reason is only
 * meant for logs.
 */
final class InvalidAccessTokenException extends SecurityValidationException
{
    public static function because(string $reason, ?Throwable $previous = null): self
    {
        return new self('The claims of the access token cannot be read: ' . $reason, ErrorCode::InvalidAccessToken, ['reason' => $reason], $previous);
    }
}
