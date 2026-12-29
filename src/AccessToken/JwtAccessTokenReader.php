<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\AccessToken;

use DateTimeImmutable;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\JoseProvider;
use Sritterkh\Jose\Serialization\TokenFormat;
use Sritterkh\OAuth\Jwks\KeySetProvider;
use Sritterkh\OAuth\Jwks\KeySetVerifier;
use Sritterkh\OpenIdConnect\Exception\InvalidAccessTokenException;

/**
 * Reads the claims of an access token issued as JWT (RFC 9068), e.g. roles or groups that providers such as Keycloak
 * or Microsoft Entra ID put only into the access token.
 *
 * Access tokens are meant for resource servers, so only what makes the claims trustworthy for the client is checked:
 * a signature with an asymmetric algorithm by a key of the provider, the issuer, the expiry and, if present, the type
 * ("at+jwt" or "JWT"). The audience is not checked: it names the resource server, not the client. Encrypted and
 * opaque access tokens have no claims for the client.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class JwtAccessTokenReader
{
    private const ACCEPTED_TYPES = ['at+jwt', 'application/at+jwt', 'jwt', 'application/jwt'];

    public function __construct(
        private readonly JoseProvider $jose,
        private readonly KeySetProvider $providerKeys,
    ) {}

    /**
     * @param list<SignatureAlgorithm> $algorithms allowed signature algorithms; symmetric ones are ignored
     *
     * @return array<string, mixed>
     *
     * @throws InvalidAccessTokenException
     */
    public function read(string $token, string $issuer, array $algorithms, DateTimeImmutable $now, int $clockSkew): array
    {
        try {
            $format = TokenFormat::detect($token);
        } catch (JoseException $e) {
            throw InvalidAccessTokenException::because('it is not a JWT', $e);
        }
        if ($format !== TokenFormat::Jws) {
            throw InvalidAccessTokenException::because('it is encrypted');
        }

        $asymmetric = array_values(array_filter($algorithms, static fn(SignatureAlgorithm $algorithm): bool => !$algorithm->isSymmetric()));
        if ($asymmetric === []) {
            throw InvalidAccessTokenException::because('no asymmetric signature algorithm is allowed');
        }
        try {
            $verified = new KeySetVerifier($this->jose->verifier(), $this->providerKeys)->verify($token, $asymmetric);
            $claims = $verified->claims();
        } catch (JoseException $e) {
            throw InvalidAccessTokenException::because('the signature is invalid: ' . $e->getMessage(), $e);
        }

        $type = $verified->header['typ'] ?? null;
        if ($type !== null && (!\is_string($type) || !\in_array(strtolower($type), self::ACCEPTED_TYPES, true))) {
            throw InvalidAccessTokenException::because('the token type is not an access token');
        }
        if (($claims['iss'] ?? null) !== $issuer) {
            throw InvalidAccessTokenException::because('"iss" does not match the issuer');
        }
        $expiry = $claims['exp'] ?? null;
        if (!\is_int($expiry)) {
            throw InvalidAccessTokenException::because('"exp" is missing or not an integer');
        }
        if ($now->getTimestamp() >= $expiry + $clockSkew) {
            throw InvalidAccessTokenException::because('the token has expired');
        }
        if (\array_key_exists('nbf', $claims) && (!\is_int($claims['nbf']) || $claims['nbf'] > $now->getTimestamp() + $clockSkew)) {
            throw InvalidAccessTokenException::because('the token is not yet valid');
        }

        return $claims;
    }
}
