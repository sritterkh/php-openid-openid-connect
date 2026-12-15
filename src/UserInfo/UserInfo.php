<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\UserInfo;

use Sritterkh\OpenIdConnect\Claims\Claims;

/**
 * A validated UserInfo response (OpenID Connect Core 1.0, section 5.3).
 */
final class UserInfo
{
    /**
     * @param array<string, mixed> $claims
     */
    public function __construct(
        public readonly array $claims,
        public readonly bool $signed = false,
    ) {}

    public function subject(): string
    {
        $sub = $this->claims['sub'] ?? '';

        return \is_string($sub) ? $sub : '';
    }

    public function claims(): Claims
    {
        return new Claims($this->claims);
    }
}
