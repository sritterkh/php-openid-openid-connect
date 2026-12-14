<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect\Tests\Claims;

use Authwerk\OAuth\Jwks\KeySetProvider;
use Authwerk\OpenIdConnect\Claims\ClaimSourceResolver;

final class FixedResolver implements ClaimSourceResolver
{
    /**
     * @param array<string, KeySetProvider> $providers
     */
    public function __construct(private readonly array $providers) {}

    public function keysFor(string $issuer): ?KeySetProvider
    {
        return $this->providers[$issuer] ?? null;
    }
}
