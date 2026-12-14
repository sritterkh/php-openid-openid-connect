<?php

declare(strict_types=1);

namespace Authwerk\OpenIdConnect;

use Authwerk\OAuth\Client\OAuthClient;
use Authwerk\OAuth\ClientAuth\AutomaticClientAuthentication;
use Authwerk\OAuth\ClientAuth\PrivateKeyJwt;
use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationCodeResult;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationRedirect;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Authwerk\OAuth\Grant\AuthorizationCode\TransactionStore;
use Authwerk\OAuth\Http\Environment;
use Authwerk\OAuth\Metadata\MetadataResolver;
use Authwerk\OAuth\Security\SecurityReport;
use Authwerk\OAuth\Security\SecurityScorer;
use Authwerk\OAuth\Token\TokenSet;
use Authwerk\OpenIdConnect\Claims\ClaimSourceResolver;
use Authwerk\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Authwerk\OpenIdConnect\Discovery\ProviderMetadata;
use Authwerk\OpenIdConnect\Exception\InvalidIdTokenException;
use Authwerk\OpenIdConnect\IdToken\IdToken;
use Authwerk\OpenIdConnect\Login\InitiatedLogin;
use Authwerk\OpenIdConnect\Login\LoginInitiation;
use Authwerk\OpenIdConnect\Request\AuthenticationRequest;
use Authwerk\OpenIdConnect\Security\OpenIdConnectSecurityCheck;
use Authwerk\OpenIdConnect\UserInfo\UserInfo;
use Authwerk\OpenIdConnect\UserInfo\UserInfoClient;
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
        private readonly ?ClaimSourceResolver $claimSources = null,
    ) {}

    public static function create(RelyingPartyConfiguration $configuration, Environment $environment, ?MetadataResolver $metadataResolver = null): self
    {
        $oauth = OAuthClient::create($configuration->client, $environment, $metadataResolver);

        return new self($configuration, $oauth, $configuration->extension->state($oauth->context));
    }

    /**
     * Returns a copy that resolves aggregated and distributed claims of the given trusted claims providers.
     */
    public function withClaimSourceResolver(ClaimSourceResolver $resolver): self
    {
        return new self($this->configuration, $this->oauth, $this->state, $resolver);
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
     * Rates the security of configuration, provider and negotiated options, including OpenID Connect specifics.
     */
    public function assessSecurity(?SecurityScorer $scorer = null): SecurityReport
    {
        return ($scorer ?? new SecurityScorer())->withCheck(new OpenIdConnectSecurityCheck())->assessClient($this->oauth->context);
    }

    /**
     * The public keys of the client (client authentication and decryption keys), e.g. to register them at the
     * provider or to serve them at the client's "jwks_uri". Never contains private key material.
     *
     * @return array{keys: list<array<string, mixed>>}
     *
     * @throws AuthwerkException
     */
    public function publicJwks(): array
    {
        $keys = $this->oauth->context->environment->keys;
        $references = [];
        $authentication = $this->configuration->client->authentication;
        if ($authentication instanceof PrivateKeyJwt || $authentication instanceof AutomaticClientAuthentication) {
            $references[] = $authentication->key();
        }
        $references[] = $this->configuration->extension->options->idTokenDecryption?->keys;

        $public = [];
        foreach (array_filter($references) as $reference) {
            foreach ($keys->keys($reference)->toPublic() as $key) {
                $public[] = $key->toArray();
            }
        }

        return ['keys' => $public];
    }

    /**
     * Fetches the UserInfo claims of the authenticated user.
     *
     * @throws AuthwerkException
     */
    public function userInfo(TokenSet $tokens, IdToken $idToken): UserInfo
    {
        return new UserInfoClient($this->state, $this->claimSources)->fetch($tokens, $idToken);
    }

    /**
     * Validates a request to the "initiate_login_uri" (third-party initiated login). Start the returned
     * authentication request with {@see authorize()}.
     *
     * @param list<string>|null $allowedTargetPrefixes allowed prefixes of "target_link_uri"; default: the origins of the redirect URIs
     *
     * @throws AuthwerkException
     */
    public function initiateLogin(ServerRequestInterface $request, ?array $allowedTargetPrefixes = null): InitiatedLogin
    {
        $allowedTargetPrefixes ??= array_values(array_unique(array_map(
            static fn(string $uri): string => (string) parse_url($uri, \PHP_URL_SCHEME) . '://' . (string) parse_url($uri, \PHP_URL_HOST) . (parse_url($uri, \PHP_URL_PORT) === null ? '' : ':' . parse_url($uri, \PHP_URL_PORT)),
            $this->configuration->client->redirectUris,
        )));

        return new LoginInitiation($this->configuration->client->issuer, $allowedTargetPrefixes)->handle($request);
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
            return new AuthenticationResult($previous->idToken, $tokens, $previous->transaction, $previous->userInfo);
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

        return new AuthenticationResult($idToken, $tokens, $previous->transaction, $previous->userInfo);
    }

    private function result(AuthorizationCodeResult $result): AuthenticationResult
    {
        $raw = $result->tokens->parameter('id_token');
        if (!\is_string($raw)) {
            throw InvalidIdTokenException::because('the token response contains no ID token'); // @codeCoverageIgnore
        }

        $idToken = $this->validated($raw);
        $userInfo = null;
        if ($this->state->options->fetchUserInfo && $this->providerMetadata()->userInfoEndpoint() !== null && $result->tokens->isBearer()) {
            $userInfo = $this->userInfo($result->tokens, $idToken);
        }

        return new AuthenticationResult($idToken, $result->tokens, $result->transaction, $userInfo);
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
