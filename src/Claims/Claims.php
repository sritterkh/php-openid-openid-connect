<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Claims;

/**
 * End-user claims with typed accessors for the standard claims (OpenID Connect Core 1.0, section 5.1).
 */
final class Claims
{
    /** Claims that describe the token rather than the user; they are never taken from UserInfo responses. */
    private const PROTOCOL_CLAIMS = ['iss', 'aud', 'exp', 'iat', 'nbf', 'nonce', 'auth_time', 'acr', 'amr', 'azp', 'at_hash', 'c_hash', 'sid', 'jti', '_claim_names', '_claim_sources'];

    /**
     * @param array<string, mixed> $claims
     */
    public function __construct(private readonly array $claims) {}

    /**
     * Combines ID token and UserInfo claims; UserInfo values take precedence for user claims. "sub" always comes from
     * the ID token (the UserInfo "sub" has been verified to be identical).
     *
     * @param array<string, mixed> $idTokenClaims
     * @param array<string, mixed> $userInfoClaims
     */
    public static function merge(array $idTokenClaims, array $userInfoClaims): self
    {
        $userClaims = array_diff_key($userInfoClaims, array_flip([...self::PROTOCOL_CLAIMS, 'sub']));

        return new self(array_diff_key([...$idTokenClaims, ...$userClaims], array_flip(self::PROTOCOL_CLAIMS)));
    }

    public function subject(): string
    {
        return (string) $this->string('sub');
    }

    public function name(): ?string
    {
        return $this->string('name');
    }

    public function givenName(): ?string
    {
        return $this->string('given_name');
    }

    public function familyName(): ?string
    {
        return $this->string('family_name');
    }

    public function middleName(): ?string
    {
        return $this->string('middle_name');
    }

    public function nickname(): ?string
    {
        return $this->string('nickname');
    }

    public function preferredUsername(): ?string
    {
        return $this->string('preferred_username');
    }

    public function profile(): ?string
    {
        return $this->string('profile');
    }

    public function picture(): ?string
    {
        return $this->string('picture');
    }

    public function website(): ?string
    {
        return $this->string('website');
    }

    public function email(): ?string
    {
        return $this->string('email');
    }

    /**
     * Only true if the provider asserts it; use verified addresses for account linking.
     */
    public function emailVerified(): bool
    {
        return ($this->claims['email_verified'] ?? null) === true;
    }

    public function gender(): ?string
    {
        return $this->string('gender');
    }

    public function birthdate(): ?string
    {
        return $this->string('birthdate');
    }

    public function zoneinfo(): ?string
    {
        return $this->string('zoneinfo');
    }

    public function locale(): ?string
    {
        return $this->string('locale');
    }

    public function phoneNumber(): ?string
    {
        return $this->string('phone_number');
    }

    public function phoneNumberVerified(): bool
    {
        return ($this->claims['phone_number_verified'] ?? null) === true;
    }

    /**
     * @return array<string, string>|null
     */
    public function address(): ?array
    {
        $address = $this->claims['address'] ?? null;

        return \is_array($address) ? array_filter($address, static fn(mixed $value, int|string $key): bool => \is_string($key) && \is_string($value), \ARRAY_FILTER_USE_BOTH) : null;
    }

    public function updatedAt(): ?int
    {
        $value = $this->claims['updated_at'] ?? null;

        return \is_int($value) ? $value : null;
    }

    public function get(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    public function has(string $name): bool
    {
        return \array_key_exists($name, $this->claims);
    }

    /**
     * @return array<string, mixed>
     */
    public function all(): array
    {
        return $this->claims;
    }

    private function string(string $name): ?string
    {
        $value = $this->claims[$name] ?? null;

        return \is_string($value) ? $value : null;
    }
}
