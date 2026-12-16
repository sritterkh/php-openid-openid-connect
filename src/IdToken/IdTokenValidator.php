<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\IdToken;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\JoseProvider;
use Sritterkh\Jose\Jws\VerifiedJws;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Serialization\CompactJws;
use Sritterkh\Jose\Serialization\TokenFormat;
use Sritterkh\OAuth\Jwks\KeySetProvider;
use Sritterkh\OAuth\Jwks\KeySetVerifier;
use Sritterkh\OpenIdConnect\Exception\AuthenticationRequirementException;
use Sritterkh\OpenIdConnect\Exception\InvalidIdTokenException;
use Sritterkh\OpenIdConnect\Request\EapAcr;

/**
 * Validates ID tokens as specified in OpenID Connect Core 1.0, section 3.1.3.7 (and 3.1.3.8 for "at_hash").
 *
 * In addition, the "typ" header must be absent or "JWT", so other JWTs of the same issuer (logout tokens, access
 * tokens, DPoP proofs) cannot be passed off as ID tokens (RFC 8725, section 3.11).
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class IdTokenValidator
{
    private const ACCEPTED_TYPES = ['jwt', 'application/jwt'];

    public function __construct(
        private readonly JoseProvider $jose,
        private readonly KeySetProvider $providerKeys,
    ) {}

    /**
     * @throws InvalidIdTokenException
     * @throws AuthenticationRequirementException if acr or max_age requirements are not met
     */
    public function validate(string $token, IdTokenExpectations $expected): IdToken
    {
        $jws = $this->decryptIfNeeded($token, $expected);
        $verified = $this->verifySignature($jws, $expected);
        $claims = $verified->claims();
        $now = $expected->now->getTimestamp();
        $skew = $expected->clockSkew;

        $type = $verified->header['typ'] ?? null;
        if (\is_string($type) && !\in_array(strtolower($type), self::ACCEPTED_TYPES, true)) {
            throw InvalidIdTokenException::because(\sprintf('the token type "%s" is not an ID token', $type));
        }

        if (($claims['iss'] ?? null) !== $expected->issuer) {
            throw InvalidIdTokenException::because('"iss" does not match the issuer');
        }

        $sub = $claims['sub'] ?? null;
        if (!\is_string($sub) || $sub === '' || \strlen($sub) > 255) {
            throw InvalidIdTokenException::because('"sub" is missing or invalid');
        }

        $this->validateAudience($claims, $expected);

        foreach (['exp', 'iat'] as $claim) {
            if (!\is_int($claims[$claim] ?? null)) {
                throw InvalidIdTokenException::because(\sprintf('"%s" is missing or not an integer', $claim));
            }
        }
        /** @var array{exp: int, iat: int} $claims */
        if ($now >= $claims['exp'] + $skew) {
            throw InvalidIdTokenException::because('the token has expired');
        }
        if ($claims['iat'] > $now + $skew) {
            throw InvalidIdTokenException::because('"iat" is in the future');
        }
        if (\array_key_exists('nbf', $claims) && (!\is_int($claims['nbf']) || $claims['nbf'] > $now + $skew)) {
            throw InvalidIdTokenException::because('the token is not yet valid');
        }

        if ($expected->nonce !== null && (!\is_string($claims['nonce'] ?? null) || !hash_equals($expected->nonce, $claims['nonce']))) {
            throw InvalidIdTokenException::because('"nonce" does not match');
        }

        $this->validateAuthentication($claims, $expected, $now);
        $this->validateAccessTokenHash($claims, $verified->algorithm, $expected);

        if (\array_key_exists('amr', $claims) && (!\is_array($claims['amr']) || array_filter($claims['amr'], is_string(...)) !== $claims['amr'])) {
            throw InvalidIdTokenException::because('"amr" is not a list of strings');
        }

        return new IdToken($jws, $claims, $verified->header);
    }

    private function decryptIfNeeded(string $token, IdTokenExpectations $expected): string
    {
        try {
            $format = TokenFormat::detect($token);
        } catch (JoseException $e) {
            throw InvalidIdTokenException::because('it is not a JWT', $e);
        }

        if ($expected->decryptionKeys === null) {
            if ($format === TokenFormat::Jwe) {
                throw InvalidIdTokenException::because('it is encrypted, but no decryption keys are configured');
            }

            return $token;
        }

        if ($format !== TokenFormat::Jwe) {
            throw InvalidIdTokenException::because('it must be encrypted');
        }

        try {
            $decrypted = $this->jose->decrypter()->decrypt($token, $expected->decryptionKeys, $expected->keyEncryptionAlgorithms, $expected->contentEncryptionAlgorithms);
        } catch (JoseException $e) {
            throw InvalidIdTokenException::because('it cannot be decrypted: ' . $e->getMessage(), $e);
        }

        return $decrypted->plaintext;
    }

    private function verifySignature(string $jws, IdTokenExpectations $expected): VerifiedJws
    {
        try {
            if (self::isUnsecured($jws)) {
                // Core 1.0, section 3.1.3.7 would allow "none" only if registered; this library never accepts it.
                throw InvalidIdTokenException::because('it is unsigned ("alg": "none"); unsigned ID tokens are never accepted');
            }
            $algorithm = SignatureAlgorithm::fromHeader(CompactJws::fromString($jws)->header);
            if ($algorithm->isSymmetric()) {
                if ($expected->symmetricKeys === null) {
                    throw InvalidIdTokenException::because(\sprintf('it is signed with "%s", but no client secret is available', $algorithm->value));
                }

                return $this->jose->verifier()->verify($jws, $expected->symmetricKeys, $expected->signatureAlgorithms);
            }

            return new KeySetVerifier($this->jose->verifier(), $this->providerKeys)->verify($jws, $expected->signatureAlgorithms);
        } catch (JoseException $e) {
            throw InvalidIdTokenException::because('the signature is invalid: ' . $e->getMessage(), $e);
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function validateAudience(array $claims, IdTokenExpectations $expected): void
    {
        $aud = $claims['aud'] ?? null;
        $audiences = \is_string($aud) ? [$aud] : (\is_array($aud) && array_is_list($aud) ? $aud : null);
        if ($audiences === null || $audiences === [] || array_filter($audiences, is_string(...)) !== $audiences) {
            throw InvalidIdTokenException::because('"aud" is missing or invalid');
        }
        if (!\in_array($expected->clientId, $audiences, true)) {
            throw InvalidIdTokenException::because('the client is not an audience');
        }
        $untrusted = array_diff($audiences, [$expected->clientId, ...$expected->trustedAudiences]);
        if ($untrusted !== []) {
            throw InvalidIdTokenException::because(\sprintf('it contains untrusted audiences (%s)', implode(', ', $untrusted)));
        }

        $azp = $claims['azp'] ?? null;
        if (\count($audiences) > 1 && $azp === null) {
            throw InvalidIdTokenException::because('"azp" is required for multiple audiences');
        }
        if ($azp !== null && $azp !== $expected->clientId) {
            throw InvalidIdTokenException::because('"azp" is not the client');
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function validateAuthentication(array $claims, IdTokenExpectations $expected, int $now): void
    {
        $authTime = $claims['auth_time'] ?? null;
        if ($authTime !== null && !\is_int($authTime)) {
            throw InvalidIdTokenException::because('"auth_time" is not an integer');
        }
        if (($expected->maxAge !== null || $expected->requireAuthTime) && $authTime === null) {
            throw InvalidIdTokenException::because('"auth_time" is required');
        }
        if ($expected->maxAge !== null && \is_int($authTime) && $now - $authTime > $expected->maxAge + $expected->clockSkew) {
            throw AuthenticationRequirementException::because('the authentication is older than max_age', ['max_age' => $expected->maxAge, 'auth_time' => $authTime]);
        }

        if ($expected->requiredAcr !== []) {
            $acr = $claims['acr'] ?? null;
            if (!EapAcr::satisfies(\is_string($acr) ? $acr : null, $expected->requiredAcr)) {
                throw AuthenticationRequirementException::because('the required authentication context class was not achieved', [
                    'required_acr' => implode(' ', $expected->requiredAcr),
                    'acr' => \is_string($acr) ? $acr : null,
                ]);
            }
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function validateAccessTokenHash(array $claims, SignatureAlgorithm $algorithm, IdTokenExpectations $expected): void
    {
        $atHash = $claims['at_hash'] ?? null;
        if ($atHash === null || $expected->accessToken === null) {
            return;
        }

        $hash = hash($algorithm->hashAlgorithm(), $expected->accessToken, true);
        $expectedHash = Base64Url::encode(substr($hash, 0, intdiv(\strlen($hash), 2)));
        if (!\is_string($atHash) || !hash_equals($expectedHash, $atHash)) {
            throw InvalidIdTokenException::because('"at_hash" does not match the access token');
        }
    }

    private static function isUnsecured(string $jws): bool
    {
        $header = json_decode(Base64Url::decode(explode('.', $jws, 2)[0]), true);

        return \is_array($header) && \is_string($header['alg'] ?? null) && strtolower($header['alg']) === 'none';
    }
}
