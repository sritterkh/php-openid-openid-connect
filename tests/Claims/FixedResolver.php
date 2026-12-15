<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Claims;

use Sritterkh\OAuth\Jwks\KeySetProvider;
use Sritterkh\OpenIdConnect\Claims\ClaimSourceResolver;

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
