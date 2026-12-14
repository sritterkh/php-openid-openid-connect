<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect\Discovery;

use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Exception\InvalidResponseException;
use Authwerk\OAuth\Http\Environment;
use Authwerk\OAuth\Http\Transport;
use Authwerk\OAuth\Http\UrlPolicy;
use InvalidArgumentException;

/**
 * Issuer discovery via WebFinger (OpenID Connect Discovery 1.0, section 2), e.g. from an e-mail address entered by
 * the user.
 */
final class WebFinger
{
    public const ISSUER_RELATION = 'http://openid.net/specs/connect/1.0/issuer';

    public function __construct(private readonly Environment $environment) {}

    /**
     * Normalises user input to a WebFinger resource (section 2.1): e-mail-like input becomes "acct:", other input
     * an https URL without fragment.
     *
     * @throws InvalidArgumentException
     */
    public static function normalize(string $input): string
    {
        $input = trim($input);
        if ($input === '') {
            throw new InvalidArgumentException('The identifier is empty.');
        }

        if (str_starts_with($input, 'acct:')) {
            return $input;
        }

        $hasScheme = preg_match('/^[a-z][a-z0-9+.-]*:\/\//i', $input) === 1;
        if (!$hasScheme && str_contains($input, '@') && !str_contains($input, '/') && !str_contains($input, '?') && !str_contains($input, '#')) {
            return 'acct:' . $input;
        }

        $url = $hasScheme ? $input : 'https://' . $input;

        return explode('#', $url, 2)[0];
    }

    /**
     * @throws AuthwerkException
     * @throws InvalidArgumentException
     */
    public function discoverIssuer(string $input): string
    {
        $resource = self::normalize($input);
        $host = str_starts_with($resource, 'acct:')
            ? substr($resource, (int) strrpos($resource, '@') + 1)
            : (string) parse_url($resource, \PHP_URL_HOST) . (parse_url($resource, \PHP_URL_PORT) === null ? '' : ':' . parse_url($resource, \PHP_URL_PORT));
        if ($host === '' || preg_match('/^[A-Za-z0-9.\-]+(:\d+)?$/', $host) !== 1) {
            throw new InvalidArgumentException('The identifier contains no valid host.');
        }

        $url = UrlPolicy::withQuery('https://' . $host . '/.well-known/webfinger', ['resource' => $resource, 'rel' => self::ISSUER_RELATION]);
        $response = new Transport($this->environment)->getJson($url, 'WebFinger endpoint');

        $links = $response->data['links'] ?? null;
        foreach (\is_array($links) ? $links : [] as $link) {
            if (\is_array($link) && ($link['rel'] ?? null) === self::ISSUER_RELATION && \is_string($link['href'] ?? null) && UrlPolicy::isSecure($link['href'], true)) {
                return $link['href'];
            }
        }

        throw InvalidResponseException::create('The WebFinger response names no OpenID Connect issuer.', ['resource' => $resource]);
    }
}
