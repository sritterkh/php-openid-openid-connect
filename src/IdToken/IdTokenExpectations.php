<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\IdToken;

use DateTimeImmutable;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\JwkSet;

/**
 * What an ID token must satisfy.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class IdTokenExpectations
{
    /**
     * @param list<SignatureAlgorithm>         $signatureAlgorithms       accepted signature algorithms
     * @param list<string>                     $trustedAudiences          further audiences that may appear besides the client
     * @param list<string>                     $requiredAcr               essential acr values (one must be achieved)
     * @param JwkSet|null                      $decryptionKeys            set if ID tokens must be encrypted
     * @param list<KeyEncryptionAlgorithm>     $keyEncryptionAlgorithms
     * @param list<ContentEncryptionAlgorithm> $contentEncryptionAlgorithms
     * @param JwkSet|null                      $symmetricKeys             the client secret as key, for HMAC-signed tokens
     */
    public function __construct(
        public readonly string $issuer,
        public readonly string $clientId,
        public readonly DateTimeImmutable $now,
        public readonly array $signatureAlgorithms,
        public readonly int $clockSkew = 60,
        public readonly ?string $nonce = null,
        public readonly ?int $maxAge = null,
        public readonly bool $requireAuthTime = false,
        public readonly array $requiredAcr = [],
        public readonly ?string $accessToken = null,
        public readonly array $trustedAudiences = [],
        public readonly ?JwkSet $decryptionKeys = null,
        public readonly array $keyEncryptionAlgorithms = [],
        public readonly array $contentEncryptionAlgorithms = [],
        public readonly ?JwkSet $symmetricKeys = null,
    ) {}
}
