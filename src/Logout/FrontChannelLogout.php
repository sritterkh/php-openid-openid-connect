<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Logout;

use Psr\Http\Message\ServerRequestInterface;
use Sritterkh\OpenIdConnect\Exception\InvalidLogoutTokenException;
use Sritterkh\OpenIdConnect\OpenIdConnectState;

/**
 * OpenID Connect Front-Channel Logout 1.0: the provider renders the RP's frontchannel_logout_uri in an iframe with
 * "iss" and "sid" when a session ends.
 *
 * Front-channel requests are not authenticated: they can only identify a provider session ("sid"), never a user.
 * End only sessions bound to that sid, and answer with {@see RESPONSE_HEADERS} and an empty page.
 */
final class FrontChannelLogout
{
    /** Headers for the response (section 3); the page must be frameable by the provider. */
    public const RESPONSE_HEADERS = ['Cache-Control' => 'no-cache, no-store', 'Pragma' => 'no-cache'];

    public function __construct(private readonly OpenIdConnectState $state) {}

    /**
     * @param bool $sessionRequired whether "iss" and "sid" must be present (frontchannel_logout_session_required)
     *
     * @return array{issuer: string, sessionId: string|null}
     *
     * @throws InvalidLogoutTokenException if the request names another issuer or lacks a required session
     */
    public function handle(ServerRequestInterface $request, bool $sessionRequired = true): array
    {
        $query = $request->getQueryParams();
        $issuer = $query['iss'] ?? null;
        $sessionId = $query['sid'] ?? null;
        $expected = $this->state->context->configuration->issuer;

        if ($issuer !== null && $issuer !== $expected) {
            throw InvalidLogoutTokenException::because('the front-channel logout request names another issuer');
        }
        if ($sessionId !== null && (!\is_string($sessionId) || $sessionId === '')) {
            throw InvalidLogoutTokenException::because('the "sid" parameter is invalid');
        }
        $sessionId = \is_string($sessionId) ? $sessionId : null;
        if ($sessionRequired && ($issuer === null || $sessionId === null)) {
            throw InvalidLogoutTokenException::because('"iss" and "sid" are required');
        }

        return ['issuer' => $expected, 'sessionId' => $sessionId];
    }
}
