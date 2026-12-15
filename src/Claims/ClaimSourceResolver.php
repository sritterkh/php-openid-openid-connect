<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Claims;

use Sritterkh\OAuth\Jwks\KeySetProvider;

/**
 * Decides which external claims providers are trusted for aggregated and distributed claims (Core 1.0, 5.6.2).
 *
 * Claims of an external provider are only used if this resolver returns its keys; the claims JWT must be signed
 * with one of them.
 */
interface ClaimSourceResolver
{
    /**
     * @return KeySetProvider|null null if the claims provider is not trusted
     */
    public function keysFor(string $issuer): ?KeySetProvider;
}
