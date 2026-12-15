<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Session;

use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OpenIdConnect\AuthenticationResult;
use Sritterkh\OpenIdConnect\OpenIdConnectState;

/**
 * OpenID Connect Session Management 1.0: the RP polls the provider's check_session_iframe from an iframe of its own
 * and learns when the user's session at the provider changes.
 *
 * Browsers increasingly block the third-party cookies this mechanism needs; prefer back-channel logout where the
 * provider supports it.
 */
final class SessionManagement
{
    public function __construct(private readonly OpenIdConnectState $state) {}

    /**
     * The provider's check_session_iframe, or null if it does not support session management.
     *
     * @throws OAuthException
     */
    public function checkSessionIframe(): ?string
    {
        $iframe = $this->state->context->metadata()->get('check_session_iframe');

        return \is_string($iframe) && str_starts_with($iframe, 'https://') ? $iframe : null;
    }

    /**
     * The HTML of the RP iframe (section 3.1): polls every $interval seconds and navigates the top window to
     * $changedUrl when the session at the provider changed. Embed it as a hidden iframe on authenticated pages.
     *
     * @param string      $changedUrl where to go on a change, e.g. a route re-authenticating with prompt=none
     * @param string|null $nonce      a CSP nonce for the inline script
     *
     * @throws OAuthException
     */
    public function rpFrame(AuthenticationResult $result, string $changedUrl, int $interval = 10, ?string $nonce = null): ?string
    {
        $iframe = $this->checkSessionIframe();
        if ($iframe === null || $result->sessionState === null) {
            return null;
        }
        $parts = parse_url($iframe);
        if ($parts === false || !isset($parts['host'])) {
            return null; // @codeCoverageIgnore
        }
        $origin = 'https://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
        $json = static fn(string|int $value): string => json_encode($value, \JSON_THROW_ON_ERROR | \JSON_HEX_TAG | \JSON_HEX_AMP | \JSON_HEX_APOS | \JSON_HEX_QUOT | \JSON_UNESCAPED_SLASHES);
        $nonceAttribute = $nonce === null ? '' : ' nonce="' . htmlspecialchars($nonce, \ENT_QUOTES) . '"';

        return '<!DOCTYPE html><html><head><meta charset="utf-8"><title></title></head><body>'
            . '<iframe id="op" src="' . htmlspecialchars($iframe, \ENT_QUOTES) . '" hidden></iframe>'
            . '<script' . $nonceAttribute . '>(function(){'
            . 'var op=document.getElementById("op"),origin=' . $json($origin) . ',message=' . $json($this->state->context->configuration->clientId . ' ' . $result->sessionState) . ';'
            . 'function check(){op.contentWindow.postMessage(message,origin);}'
            . 'window.addEventListener("message",function(e){if(e.origin!==origin){return;}'
            . 'if(e.data==="changed"){window.top.location.href=' . $json($changedUrl) . ';}},false);'
            . 'op.addEventListener("load",function(){check();setInterval(check,' . $json(max(1, $interval) * 1000) . ');});'
            . '})();</script></body></html>';
    }
}
