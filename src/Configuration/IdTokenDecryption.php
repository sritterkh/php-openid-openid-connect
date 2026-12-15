<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Configuration;

use InvalidArgumentException;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\OAuth\Credential\KeyReference;

/**
 * Keys and algorithms for encrypted ID tokens (and UserInfo responses). If configured, unencrypted tokens are rejected.
 */
final class IdTokenDecryption
{
    /**
     * @param list<KeyEncryptionAlgorithm>     $algorithms        at least one
     * @param list<ContentEncryptionAlgorithm> $contentAlgorithms at least one
     *
     * @throws InvalidArgumentException if a list is empty
     */
    public function __construct(
        public readonly KeyReference $keys,
        public readonly array $algorithms = [KeyEncryptionAlgorithm::RsaOaep256, KeyEncryptionAlgorithm::EcdhEs, KeyEncryptionAlgorithm::EcdhEsA256Kw],
        public readonly array $contentAlgorithms = [ContentEncryptionAlgorithm::A256Gcm, ContentEncryptionAlgorithm::A128CbcHs256],
    ) {
        if ($algorithms === [] || $contentAlgorithms === []) {
            throw new InvalidArgumentException('At least one key and one content encryption algorithm is required.');
        }
    }
}
