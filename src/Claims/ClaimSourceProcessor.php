<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Claims;

use Psr\Http\Message\ResponseInterface;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Serialization\CompactJws;
use Sritterkh\OAuth\Bearer\BearerTokenUsage;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Http\Transport;
use Sritterkh\OAuth\Http\UrlPolicy;
use Sritterkh\OAuth\Jwks\KeySetVerifier;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * Resolves aggregated and distributed claims (OpenID Connect Core 1.0, section 5.6.2).
 *
 * Unresolvable sources (untrusted provider, invalid signature, unreachable endpoint) are skipped and logged, so a
 * misbehaving claims provider never breaks the login; their claims are simply absent.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class ClaimSourceProcessor
{
    public function __construct(
        private readonly ClaimSourceResolver $resolver,
        private readonly Environment $environment,
        private readonly EffectivePolicy $policy,
    ) {}

    /**
     * @param array<string, mixed> $claims
     *
     * @return array<string, mixed> the claims with resolved values added and the source references removed
     */
    public function process(array $claims): array
    {
        $names = $claims['_claim_names'] ?? null;
        $sources = $claims['_claim_sources'] ?? null;
        unset($claims['_claim_names'], $claims['_claim_sources']);

        if (!\is_array($names) || !\is_array($sources)) {
            return $claims;
        }

        $resolved = [];
        foreach ($sources as $sourceName => $source) {
            if (\is_array($source) && \in_array($sourceName, $names, true)) {
                $resolved[$sourceName] = $this->resolve((string) $sourceName, $source);
            }
        }

        foreach ($names as $claim => $sourceName) {
            $values = \is_string($sourceName) ? ($resolved[$sourceName] ?? []) : [];
            if (\is_string($claim) && \array_key_exists($claim, $values)) {
                $claims[$claim] = $values[$claim];
            }
        }

        return $claims;
    }

    /**
     * @param array<array-key, mixed> $source
     *
     * @return array<string, mixed>
     */
    private function resolve(string $name, array $source): array
    {
        try {
            $jwt = $source['JWT'] ?? null;
            if (!\is_string($jwt)) {
                $jwt = $this->fetch($source);
            }

            return $jwt === null ? [] : $this->verify($jwt);
        } catch (OAuthException|JoseException $e) {
            $this->environment->logger->warning('The claim source {source} could not be resolved: {reason}', ['source' => $name, 'reason' => $e->getMessage()]);

            return [];
        }
    }

    /**
     * @param array<array-key, mixed> $source
     */
    private function fetch(array $source): ?string
    {
        $endpoint = $source['endpoint'] ?? null;
        if (!\is_string($endpoint) || !UrlPolicy::isSecure($endpoint, true)) {
            return null;
        }

        $request = $this->environment->requestFactory->createRequest('GET', $endpoint)->withHeader('Accept', 'application/jwt');
        $accessToken = $source['access_token'] ?? null;
        if (\is_string($accessToken)) {
            $request = new BearerTokenUsage()->authorize($request, $accessToken);
        }

        $response = new Transport($this->environment)->send($request, 'claims endpoint');

        return $response->getStatusCode() === 200 ? self::body($response) : null;
    }

    /**
     * @return array<string, mixed>
     */
    private function verify(string $jwt): array
    {
        // The issuer is read before verification only to look up its keys; nothing else is trusted yet.
        $unverifiedClaims = json_decode(CompactJws::fromString($jwt)->payload, true);
        $iss = \is_array($unverifiedClaims) ? ($unverifiedClaims['iss'] ?? null) : null;
        $keys = \is_string($iss) ? $this->resolver->keysFor($iss) : null;
        if ($keys === null) {
            return [];
        }

        $claims = new KeySetVerifier($this->environment->jose->verifier(), $keys)
            ->verify($jwt, array_values(array_filter($this->policy->tokenSigningAlgorithms(), static fn($algorithm): bool => !$algorithm->isSymmetric())))
            ->claims();
        unset($claims['iss'], $claims['aud'], $claims['exp'], $claims['iat'], $claims['nbf'], $claims['jti']);

        return $claims;
    }

    private static function body(ResponseInterface $response): string
    {
        return trim((string) $response->getBody());
    }
}
