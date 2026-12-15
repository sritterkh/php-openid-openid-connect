<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Claims;

use InvalidArgumentException;
use JsonException;
use stdClass;

/**
 * The "claims" request parameter (OpenID Connect Core 1.0, section 5.5): requests individual claims in the ID token
 * or the UserInfo response, optionally as essential or with specific values.
 */
final class ClaimsRequest
{
    /**
     * @param array<string, array<string, mixed>|null> $idToken
     * @param array<string, array<string, mixed>|null> $userInfo
     */
    private function __construct(
        private readonly array $idToken = [],
        private readonly array $userInfo = [],
    ) {}

    public static function create(): self
    {
        return new self();
    }

    /**
     * @param list<string>|null $values
     */
    public function withIdTokenClaim(string $claim, bool $essential = false, ?string $value = null, ?array $values = null): self
    {
        return new self([...$this->idToken, $claim => self::request($essential, $value, $values)], $this->userInfo);
    }

    /**
     * @param list<string>|null $values
     */
    public function withUserInfoClaim(string $claim, bool $essential = false, ?string $value = null, ?array $values = null): self
    {
        return new self($this->idToken, [...$this->userInfo, $claim => self::request($essential, $value, $values)]);
    }

    /**
     * Requires the given authentication context classes (essential "acr" claim in the ID token).
     */
    public function withRequiredAcr(string ...$values): self
    {
        if ($values === []) {
            throw new InvalidArgumentException('At least one acr value is required.');
        }

        return $this->withIdTokenClaim('acr', true, null, array_values($values));
    }

    public function isEmpty(): bool
    {
        return $this->idToken === [] && $this->userInfo === [];
    }

    public function toJson(): string
    {
        $request = [];
        if ($this->idToken !== []) {
            $request['id_token'] = $this->idToken;
        }
        if ($this->userInfo !== []) {
            $request['userinfo'] = $this->userInfo;
        }

        return json_encode($request === [] ? new stdClass() : $request, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
    }

    /**
     * The acr values that are essential in a "claims" parameter, if any.
     *
     * @return list<string>
     */
    public static function requiredAcrFromJson(?string $json): array
    {
        if ($json === null) {
            return [];
        }

        try {
            $claims = json_decode($json, true, 16, \JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return [];
        }

        $acr = \is_array($claims) && \is_array($claims['id_token'] ?? null) ? ($claims['id_token']['acr'] ?? null) : null;
        if (!\is_array($acr) || ($acr['essential'] ?? false) !== true) {
            return [];
        }

        $values = \is_array($acr['values'] ?? null) ? $acr['values'] : (isset($acr['value']) ? [$acr['value']] : []);

        return array_values(array_filter($values, is_string(...)));
    }

    /**
     * @param list<string>|null $values
     *
     * @return array<string, mixed>|null
     */
    private static function request(bool $essential, ?string $value, ?array $values): ?array
    {
        $request = array_filter(['essential' => $essential ? true : null, 'value' => $value, 'values' => $values], static fn(mixed $item): bool => $item !== null);

        return $request === [] ? null : $request;
    }
}
