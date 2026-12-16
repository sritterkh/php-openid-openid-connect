<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Login;

use Psr\Http\Message\ServerRequestInterface;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\IssuerMismatchException;
use Sritterkh\OAuth\Http\UrlPolicy;

/**
 * Validates requests to the "initiate_login_uri" (OpenID Connect Core 1.0, section 4).
 *
 * "iss" must be the configured provider. "target_link_uri" is attacker-controllable and must only be used if it
 * points to an allowed location (open redirect protection, section 4 and RFC 9700, section 4.11).
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class LoginInitiation
{
    /**
     * @param list<string> $allowedTargetPrefixes absolute URL prefixes "target_link_uri" may start with
     */
    public function __construct(
        private readonly string $issuer,
        private readonly array $allowedTargetPrefixes,
    ) {}

    /**
     * @throws IssuerMismatchException  if the request names another issuer
     * @throws InvalidResponseException if "target_link_uri" is not allowed
     */
    public function handle(ServerRequestInterface $request): InitiatedLogin
    {
        $parameters = strtoupper($request->getMethod()) === 'POST' ? $request->getParsedBody() : $request->getQueryParams();
        $parameters = \is_array($parameters) ? $parameters : [];

        $issuer = \is_string($parameters['iss'] ?? null) ? $parameters['iss'] : null;
        if ($issuer !== $this->issuer) {
            throw IssuerMismatchException::create($this->issuer, $issuer, 'login initiation request');
        }

        $loginHint = \is_string($parameters['login_hint'] ?? null) && $parameters['login_hint'] !== '' ? $parameters['login_hint'] : null;
        $target = \is_string($parameters['target_link_uri'] ?? null) && $parameters['target_link_uri'] !== '' ? $parameters['target_link_uri'] : null;
        if ($target !== null && !$this->isAllowedTarget($target)) {
            throw InvalidResponseException::create('The "target_link_uri" of the login initiation request is not an allowed location.', ['target_link_uri' => $target]);
        }

        return new InitiatedLogin($loginHint, $target);
    }

    private function isAllowedTarget(string $target): bool
    {
        if (!UrlPolicy::isSecure($target, true) || str_contains($target, '\\')) {
            return false;
        }

        foreach ($this->allowedTargetPrefixes as $prefix) {
            if (str_starts_with($target, rtrim($prefix, '/') . '/') || $target === rtrim($prefix, '/')) {
                return true;
            }
        }

        return false;
    }
}
