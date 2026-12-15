<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Logout;

use DateTimeImmutable;
use Psr\Http\Message\ServerRequestInterface;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Serialization\CompactJws;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Jwks\KeySetVerifier;
use Sritterkh\OpenIdConnect\Exception\InvalidLogoutTokenException;
use Sritterkh\OpenIdConnect\OpenIdConnectState;

/**
 * OpenID Connect Back-Channel Logout 1.0: the provider posts a signed logout token to the RP's
 * backchannel_logout_uri when a session ends.
 *
 * ```php
 * try {
 *     $token = $rp->backChannelLogout()->handle($request);
 *     // end all local sessions for which $token->matches($binding)
 *     return new Response(200, ['Cache-Control' => 'no-store']);
 * } catch (InvalidLogoutTokenException) {
 *     return new Response(400, ['Cache-Control' => 'no-store']);
 * }
 * ```
 */
final class BackChannelLogout
{
    /** Without "exp", logout tokens older than this are refused. */
    public const MAX_AGE_WITHOUT_EXPIRY = 300;

    public function __construct(private readonly OpenIdConnectState $state) {}

    /**
     * Validates the "logout_token" parameter of a back-channel logout request.
     *
     * @throws InvalidLogoutTokenException
     * @throws OAuthException if the provider's keys cannot be loaded
     */
    public function handle(ServerRequestInterface $request): LogoutToken
    {
        if (strtoupper($request->getMethod()) !== 'POST') {
            throw InvalidLogoutTokenException::because('the request is not a POST request');
        }
        $body = $request->getParsedBody();
        if (!\is_array($body)) {
            parse_str((string) $request->getBody(), $body);
        }
        $token = $body['logout_token'] ?? null;
        if (!\is_string($token) || $token === '') {
            throw InvalidLogoutTokenException::because('the request contains no "logout_token"');
        }

        return $this->validate($token);
    }

    /**
     * Validates a logout token as specified in section 2.6, including replay protection by "jti".
     *
     * @throws InvalidLogoutTokenException
     * @throws OAuthException
     */
    public function validate(string $token): LogoutToken
    {
        $expected = $this->state->expectations();

        try {
            $jws = CompactJws::fromString($token);
            $type = $jws->header['typ'] ?? null;
            if ($type !== null && (!\is_string($type) || !\in_array(strtolower($type), ['logout+jwt', 'application/logout+jwt'], true))) {
                throw InvalidLogoutTokenException::because('the "typ" header is not "logout+jwt"');
            }
            $algorithm = SignatureAlgorithm::fromHeader($jws->header);
            $verified = $algorithm->isSymmetric()
                ? ($expected->symmetricKeys !== null
                    ? $this->state->context->environment->jose->verifier()->verify($token, $expected->symmetricKeys, $expected->signatureAlgorithms)
                    : throw InvalidLogoutTokenException::because(\sprintf('it is signed with "%s", but no client secret is available', $algorithm->value)))
                : new KeySetVerifier($this->state->context->environment->jose->verifier(), $this->state->providerKeys())->verify($token, $expected->signatureAlgorithms);
        } catch (JoseException $e) {
            throw InvalidLogoutTokenException::because('the signature is invalid: ' . $e->getMessage(), $e);
        }

        $claims = $verified->claims();
        $now = $expected->now->getTimestamp();
        $skew = $expected->clockSkew;

        if (($claims['iss'] ?? null) !== $expected->issuer) {
            throw InvalidLogoutTokenException::because('the issuer does not match');
        }
        $audience = $claims['aud'] ?? null;
        if (!(\is_string($audience) && $audience === $expected->clientId) && !(\is_array($audience) && \in_array($expected->clientId, $audience, true))) {
            throw InvalidLogoutTokenException::because('the client is not an audience');
        }
        $issuedAt = $claims['iat'] ?? null;
        if (!\is_int($issuedAt) || $issuedAt > $now + $skew) {
            throw InvalidLogoutTokenException::because('"iat" is missing or in the future');
        }
        $expiresAt = $claims['exp'] ?? null;
        if ($expiresAt !== null && (!\is_int($expiresAt) || $expiresAt <= $now - $skew)) {
            throw InvalidLogoutTokenException::because('the token has expired');
        }
        if ($expiresAt === null && $issuedAt < $now - self::MAX_AGE_WITHOUT_EXPIRY - $skew) {
            throw InvalidLogoutTokenException::because('the token is too old');
        }
        $events = $claims['events'] ?? null;
        if (!\is_array($events) || !\is_array($events[LogoutToken::EVENT] ?? null)) {
            throw InvalidLogoutTokenException::because(\sprintf('the "events" claim has no "%s" member', LogoutToken::EVENT));
        }
        $subject = $claims['sub'] ?? null;
        $sessionId = $claims['sid'] ?? null;
        if (($subject !== null && !\is_string($subject)) || ($sessionId !== null && !\is_string($sessionId)) || ($subject === null && $sessionId === null)) {
            throw InvalidLogoutTokenException::because('it contains neither a valid "sub" nor "sid"');
        }
        if (\array_key_exists('nonce', $claims)) {
            throw InvalidLogoutTokenException::because('it contains a "nonce" (an ID token is not a logout token)');
        }
        $id = $claims['jti'] ?? null;
        if (!\is_string($id) || $id === '') {
            throw InvalidLogoutTokenException::because('"jti" is missing');
        }

        $cache = $this->state->context->environment->cache;
        $replayKey = 'oidc.logout_token.' . hash('sha256', $expected->issuer . "\n" . $id);
        if ($cache->has($replayKey)) {
            throw InvalidLogoutTokenException::because('it was already used');
        }
        $cache->set($replayKey, true, max(60, ($expiresAt ?? $issuedAt + self::MAX_AGE_WITHOUT_EXPIRY) - $now + $skew));

        return new LogoutToken($expected->issuer, $subject, $sessionId, $id, new DateTimeImmutable('@' . $issuedAt), $claims);
    }
}
