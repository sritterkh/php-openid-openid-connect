<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Logout;

use InvalidArgumentException;
use Psr\Http\Message\ServerRequestInterface;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OpenIdConnect\OpenIdConnectState;

/**
 * RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): ends the user's session at the provider.
 *
 * End the local session first, then redirect. If a post-logout redirect URI is used, keep the state and check it
 * with {@see verifyReturn()} when the user comes back.
 */
final class RpInitiatedLogout
{
    public function __construct(private readonly OpenIdConnectState $state) {}

    /**
     * Whether the provider supports RP-initiated logout (it publishes an "end_session_endpoint").
     *
     * @throws OAuthException
     */
    public function isSupported(): bool
    {
        return $this->state->providerMetadata()->endSessionEndpoint() !== null;
    }

    /**
     * @throws InvalidArgumentException      if the post-logout redirect URI is not registered
     * @throws ProviderIncompatibleException if the provider has no end session endpoint
     * @throws OAuthException
     */
    public function start(LogoutRequest $request = new LogoutRequest()): LogoutRedirect
    {
        $metadata = $this->state->providerMetadata();
        $endpoint = $metadata->endSessionEndpoint() ?? throw new ProviderIncompatibleException(
            $metadata->issuer(),
            [new Violation('configuration', 'The provider has no end session endpoint (RP-initiated logout).')],
        );

        $state = null;
        $parameters = ['client_id' => $this->state->context->configuration->clientId];
        if ($request->postLogoutRedirectUri !== null) {
            if (!\in_array($request->postLogoutRedirectUri, $this->state->options->postLogoutRedirectUris, true)) {
                throw new InvalidArgumentException(\sprintf('The post-logout redirect URI "%s" is not registered in the configuration.', $request->postLogoutRedirectUri));
            }
            $state = Base64Url::encode(random_bytes(32));
            $parameters['post_logout_redirect_uri'] = $request->postLogoutRedirectUri;
            $parameters['state'] = $state;
        }
        $parameters += array_filter([
            'id_token_hint' => $request->idTokenHint,
            'logout_hint' => $request->logoutHint,
            'ui_locales' => $request->uiLocales === [] ? null : implode(' ', $request->uiLocales),
        ], static fn(?string $value): bool => $value !== null);

        $separator = str_contains($endpoint, '?') ? '&' : '?';

        return new LogoutRedirect($endpoint . $separator . http_build_query($parameters, '', '&', \PHP_QUERY_RFC3986), $state);
    }

    /**
     * Checks the state when the user returns to the post-logout redirect URI.
     *
     * @param ServerRequestInterface|array<string, mixed> $response
     *
     * @throws TransactionException if the state does not match (the request was not initiated here)
     */
    public function verifyReturn(ServerRequestInterface|array $response, string $expectedState): void
    {
        $parameters = \is_array($response) ? $response : $response->getQueryParams();
        $state = $parameters['state'] ?? null;
        if (!\is_string($state) || !hash_equals($expectedState, $state)) {
            throw TransactionException::notFound();
        }
    }
}
