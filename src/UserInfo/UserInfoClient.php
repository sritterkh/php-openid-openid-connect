<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\UserInfo;

use JsonException;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Serialization\TokenFormat;
use Sritterkh\OAuth\Bearer\BearerError;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProtocolErrorException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransportException;
use Sritterkh\OAuth\Jwks\KeySetVerifier;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Resource\ResourceClient;
use Sritterkh\OAuth\Token\TokenSet;
use Sritterkh\OpenIdConnect\Claims\ClaimSourceProcessor;
use Sritterkh\OpenIdConnect\Claims\ClaimSourceResolver;
use Sritterkh\OpenIdConnect\Exception\InvalidUserInfoException;
use Sritterkh\OpenIdConnect\IdToken\IdToken;
use Sritterkh\OpenIdConnect\OpenIdConnectState;

/**
 * Fetches and validates UserInfo responses: JSON, signed or encrypted JWT (OpenID Connect Core 1.0, section 5.3).
 *
 * The "sub" must be identical to the ID token's (section 5.3.2) to prevent token substitution. Signed responses
 * must also carry the provider as "iss" and the client as "aud".
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class UserInfoClient
{
    public function __construct(
        private readonly OpenIdConnectState $state,
        private readonly ?ClaimSourceResolver $claimSources = null,
    ) {}

    /**
     * @throws OAuthException
     */
    public function fetch(TokenSet $tokens, IdToken $idToken): UserInfo
    {
        $context = $this->state->context;
        $provider = $this->state->providerMetadata();
        $endpoint = $provider->userInfoEndpoint() ?? throw new ProviderIncompatibleException($provider->issuer(), [new Violation('openid-connect', 'The provider has no UserInfo endpoint.')]);

        $request = $context->environment->requestFactory->createRequest('GET', $endpoint)->withHeader('Accept', 'application/json, application/jwt');
        // Bearer or DPoP-bound access token (RFC 9449, section 7), including the DPoP nonce handshake.
        $response = new ResourceClient($context)->send($request, $tokens);

        $status = $response->getStatusCode();
        if ($status === 401 || $status === 403) {
            $error = BearerError::fromResponse($response);
            throw ProtocolErrorException::fromErrorResponse([
                'error' => $error !== null && $error->error !== null ? $error->error : 'invalid_token',
                'error_description' => $error?->description(),
            ], 'UserInfo endpoint');
        }
        if ($status !== 200) {
            throw TransportException::unexpectedResponse('UserInfo endpoint', $status, $response->getReasonPhrase());
        }

        $body = trim((string) $response->getBody());
        $isJwt = str_starts_with(strtolower($response->getHeaderLine('Content-Type')), 'application/jwt');
        $claims = $isJwt ? $this->claimsFromJwt($body) : self::claimsFromJson($body);

        if (($claims['sub'] ?? null) !== $idToken->subject()) {
            throw InvalidUserInfoException::because('"sub" does not match the ID token');
        }

        if ($this->claimSources !== null) {
            $claims = new ClaimSourceProcessor($this->claimSources, $context->environment, $context->configuration->policy)->process($claims);
        }

        return new UserInfo($claims, $isJwt);
    }

    /**
     * @return array<string, mixed>
     */
    private function claimsFromJwt(string $jwt): array
    {
        $context = $this->state->context;
        $expectations = $this->state->expectations();

        try {
            if (TokenFormat::detect($jwt) === TokenFormat::Jwe) {
                if ($expectations->decryptionKeys === null) {
                    throw InvalidUserInfoException::because('it is encrypted, but no decryption keys are configured');
                }
                $decrypted = $context->environment->jose->decrypter()->decrypt($jwt, $expectations->decryptionKeys, $expectations->keyEncryptionAlgorithms, $expectations->contentEncryptionAlgorithms);
                $jwt = trim($decrypted->plaintext);
                if (str_starts_with($jwt, '{')) {
                    // Encrypted but not signed (Core 1.0, section 5.3.2).
                    return self::claimsFromJson($jwt);
                }
            }

            $supported = $this->state->providerMetadata()->userInfoSigningAlgValuesSupported();
            $algorithms = array_values(array_filter(
                $expectations->signatureAlgorithms,
                static fn(SignatureAlgorithm $algorithm): bool => !$algorithm->isSymmetric() && ($supported === null || \in_array($algorithm->value, $supported, true)),
            ));
            $claims = new KeySetVerifier($context->environment->jose->verifier(), $this->state->providerKeys())->verify($jwt, $algorithms)->claims();
        } catch (JoseException $e) {
            throw InvalidUserInfoException::because('the response JWT is invalid: ' . $e->getMessage(), $e);
        }

        if (($claims['iss'] ?? null) !== $expectations->issuer) {
            throw InvalidUserInfoException::because('"iss" does not match the issuer');
        }
        $aud = $claims['aud'] ?? null;
        if (!(\is_string($aud) && $aud === $expectations->clientId) && !(\is_array($aud) && \in_array($expectations->clientId, $aud, true))) {
            throw InvalidUserInfoException::because('the client is not an audience');
        }

        return $claims;
    }

    /**
     * @return array<string, mixed>
     */
    private static function claimsFromJson(string $json): array
    {
        try {
            $claims = json_decode($json, true, 32, \JSON_THROW_ON_ERROR | \JSON_BIGINT_AS_STRING);
        } catch (JsonException $e) {
            throw InvalidUserInfoException::because('the response is not valid JSON', $e);
        }
        if (!\is_array($claims) || ($claims !== [] && array_is_list($claims))) {
            throw InvalidUserInfoException::because('the response is not a JSON object');
        }

        /** @var array<string, mixed> $claims */
        return $claims;
    }
}
