<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Exception;

use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\SecurityValidationException;
use Throwable;

/**
 * The UserInfo response failed validation (OpenID Connect Core 1.0, section 5.3.4).
 */
final class InvalidUserInfoException extends SecurityValidationException
{
    public static function because(string $reason, ?Throwable $previous = null): self
    {
        return new self('The UserInfo response is invalid: ' . $reason, ErrorCode::InvalidUserInfo, ['reason' => $reason], $previous);
    }
}
