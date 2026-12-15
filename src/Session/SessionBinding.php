<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Session;

use InvalidArgumentException;
use Sritterkh\OpenIdConnect\IdToken\IdToken;

/**
 * Links a local session to the provider session, so front-channel and back-channel logout can find it.
 * Store it with the framework's session after login.
 */
final class SessionBinding
{
    public function __construct(
        public readonly string $issuer,
        public readonly string $subject,
        public readonly ?string $sessionId = null,
    ) {}

    public static function fromIdToken(IdToken $idToken): self
    {
        return new self($idToken->issuer(), $idToken->subject(), $idToken->sessionId());
    }

    /**
     * @return array{iss: string, sub: string, sid: string|null}
     */
    public function toArray(): array
    {
        return ['iss' => $this->issuer, 'sub' => $this->subject, 'sid' => $this->sessionId];
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $sid = $data['sid'] ?? null;
        if (!\is_string($data['iss'] ?? null) || !\is_string($data['sub'] ?? null) || ($sid !== null && !\is_string($sid))) {
            throw new InvalidArgumentException('The data is not a serialised session binding.');
        }

        return new self($data['iss'], $data['sub'], $sid);
    }
}
