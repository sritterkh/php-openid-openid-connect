<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Logout;

use DateTimeImmutable;
use Sritterkh\OpenIdConnect\Session\SessionBinding;

/**
 * A validated back-channel logout token: log out the sessions of this subject and/or provider session.
 */
final class LogoutToken
{
    public const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * @param array<string, mixed> $claims
     */
    public function __construct(
        public readonly string $issuer,
        public readonly ?string $subject,
        public readonly ?string $sessionId,
        public readonly string $id,
        public readonly DateTimeImmutable $issuedAt,
        public readonly array $claims,
    ) {}

    /**
     * Whether a session belongs to this logout: same issuer, and the same provider session ("sid") or — if the token
     * names no session — the same subject.
     */
    public function matches(SessionBinding $binding): bool
    {
        if ($binding->issuer !== $this->issuer) {
            return false;
        }
        if ($this->subject !== null && $binding->subject !== $this->subject) {
            return false;
        }

        return $this->sessionId === null || $binding->sessionId === $this->sessionId;
    }
}
