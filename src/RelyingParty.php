<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect;

use Authwerk\OAuth\Client\OAuthClient;
use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationCodeResult;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationRedirect;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Authwerk\OAuth\Grant\AuthorizationCode\TransactionStore;
use Authwerk\OAuth\Http\Environment;
use Authwerk\OAuth\Metadata\MetadataResolver;
use Authwerk\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Authwerk\OpenIdConnect\Discovery\ProviderMetadata;
use Authwerk\OpenIdConnect\Exception\InvalidIdTokenException;
use Authwerk\OpenIdConnect\IdToken\IdToken;
use Authwerk\OpenIdConnect\Request\AuthenticationRequest;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Entry point to one OpenID Connect relying party.
 *
 *     $rp = RelyingParty::create($configuration, $environment);
 *     $redirect = $rp->authorize();                       // login route
 *     $result = $rp->handleCallback($request, $store);    // callback route
 */
final class RelyingParty
{
    private function __construct(
        public readonly RelyingPartyConfiguration $configuration,
        public readonly OAuthClient $oauth,
        private readonly OpenIdConnectState $state,
    ) {}

    public static function create(RelyingPartyConfiguration $configuration, Environment $environment, ?MetadataResolver $metadataResolver = null): self
    {
        $oauth = OAuthClient::create($configuration->client, $environment, $metadataResolver);

        return new self($configuration, $oauth, $configuration->extension->state($oauth->context));
    }

    /**
     * @throws AuthwerkException
     */
    public function providerMetadata(): ProviderMetadata
    {
        return $this->state->providerMetadata();
    }

    /**
     * Starts an authentication. Store the transaction of the result until the callback arrives.
     *
     * @throws AuthwerkException
     */
    public function authorize(AuthenticationRequest $request = new AuthenticationRequest()): AuthorizationRedirect
    {
        return $this->oauth->authorizationCode()->start($request->toAuthorizationRequest());
    }

    /**
     * Completes the authentication in the callback route.
     *
     * @throws AuthwerkException
     */
    public function handleCallback(ServerRequestInterface $request, TransactionStore $store): AuthenticationResult
    {
        return $this->result($this->oauth->authorizationCode()->complete($request, $store));
    }

    /**
     * @param ServerRequestInterface|array<string, string> $response
     *
     * @throws AuthwerkException
     */
    public function completeWithTransaction(ServerRequestInterface|array $response, AuthorizationTransaction $transaction): AuthenticationResult
    {
        return $this->result($this->oauth->authorizationCode()->completeWithTransaction($response, $transaction));
    }

    /**
     * Refreshes the tokens. A new ID token must belong to the same authentication (OpenID Connect Core 1.0, 12.2).
     *
     * @throws AuthwerkException
     */
    public function refresh(AuthenticationResult $previous): AuthenticationResult
    {
        $tokens = $this->oauth->refreshTokens()->refresh($previous->tokens);
        $raw = $tokens->parameter('id_token');
        if (!\is_string($raw)) {
            return new AuthenticationResult($previous->idToken, $tokens, $previous->transaction);
        }

        $idToken = $this->validated($raw);
        $original = $previous->idToken;
        $mismatch = match (true) {
            $idToken->issuer() !== $original->issuer() => 'iss',
            $idToken->subject() !== $original->subject() => 'sub',
            self::sorted($idToken->audience()) !== self::sorted($original->audience()) => 'aud',
            $idToken->authorizedParty() !== null && $idToken->authorizedParty() !== $original->authorizedParty() => 'azp',
            $idToken->authTime() !== null && $idToken->authTime()->getTimestamp() !== $original->authTime()?->getTimestamp() => 'auth_time',
            $idToken->nonce() !== null && $idToken->nonce() !== $original->nonce() => 'nonce',
            default => null,
        };
        if ($mismatch !== null) {
            throw InvalidIdTokenException::because(\sprintf('"%s" of the refreshed ID token differs from the original one', $mismatch));
        }

        return new AuthenticationResult($idToken, $tokens, $previous->transaction);
    }

    private function result(AuthorizationCodeResult $result): AuthenticationResult
    {
        $raw = $result->tokens->parameter('id_token');
        if (!\is_string($raw)) {
            throw InvalidIdTokenException::because('the token response contains no ID token'); // @codeCoverageIgnore
        }

        return new AuthenticationResult($this->validated($raw), $result->tokens, $result->transaction);
    }

    private function validated(string $raw): IdToken
    {
        return $this->state->validated($raw) ?? throw InvalidIdTokenException::because('the ID token was not validated'); // @codeCoverageIgnore
    }

    /**
     * @param list<string> $values
     *
     * @return list<string>
     */
    private static function sorted(array $values): array
    {
        sort($values);

        return $values;
    }
}
