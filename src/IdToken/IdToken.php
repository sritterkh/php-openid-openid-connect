<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\IdToken;

use DateTimeImmutable;

/**
 * A validated ID token (OpenID Connect Core 1.0, section 2).
 */
final class IdToken
{
    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public function __construct(
        public readonly string $raw,
        public readonly array $claims,
        public readonly array $header = [],
    ) {}

    public function issuer(): string
    {
        return (string) $this->string('iss');
    }

    public function subject(): string
    {
        return (string) $this->string('sub');
    }

    /**
     * @return list<string>
     */
    public function audience(): array
    {
        $aud = $this->claims['aud'] ?? null;

        return \is_string($aud) ? [$aud] : (\is_array($aud) ? array_values(array_filter($aud, is_string(...))) : []);
    }

    public function expiresAt(): DateTimeImmutable
    {
        return new DateTimeImmutable('@' . (int) $this->integer('exp'));
    }

    public function issuedAt(): DateTimeImmutable
    {
        return new DateTimeImmutable('@' . (int) $this->integer('iat'));
    }

    public function authTime(): ?DateTimeImmutable
    {
        $authTime = $this->integer('auth_time');

        return $authTime === null ? null : new DateTimeImmutable('@' . $authTime);
    }

    public function nonce(): ?string
    {
        return $this->string('nonce');
    }

    public function acr(): ?string
    {
        return $this->string('acr');
    }

    /**
     * @return list<string>
     */
    public function amr(): array
    {
        $amr = $this->claims['amr'] ?? null;

        return \is_array($amr) ? array_values(array_filter($amr, is_string(...))) : [];
    }

    public function authorizedParty(): ?string
    {
        return $this->string('azp');
    }

    /**
     * The session ID (Front-Channel and Back-Channel Logout).
     */
    public function sessionId(): ?string
    {
        return $this->string('sid');
    }

    public function claim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    private function string(string $name): ?string
    {
        $value = $this->claims[$name] ?? null;

        return \is_string($value) ? $value : null;
    }

    private function integer(string $name): ?int
    {
        $value = $this->claims[$name] ?? null;

        return \is_int($value) ? $value : null;
    }
}
