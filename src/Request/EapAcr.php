<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Request;

/**
 * Authentication context class references of the "OpenID Connect Extended Authentication Profile (EAP) ACR Values"
 * specification.
 */
final class EapAcr
{
    /** Phishing-resistant authentication (e.g. FIDO/WebAuthn). */
    public const PHISHING_RESISTANT = 'phr';

    /** Phishing-resistant authentication with a hardware-protected key. */
    public const PHISHING_RESISTANT_HARDWARE = 'phrh';

    private function __construct() {}

    /**
     * Whether an achieved "acr" satisfies one of the requested values. "phrh" is stronger than "phr" and satisfies a
     * request for it.
     *
     * @param list<string> $requested
     */
    public static function satisfies(?string $achieved, array $requested): bool
    {
        if ($achieved === null) {
            return false;
        }

        return \in_array($achieved, $requested, true)
            || ($achieved === self::PHISHING_RESISTANT_HARDWARE && \in_array(self::PHISHING_RESISTANT, $requested, true));
    }
}
