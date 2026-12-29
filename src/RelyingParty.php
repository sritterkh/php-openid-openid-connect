<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect;

use Psr\Http\Message\ServerRequestInterface;
use Sritterkh\OAuth\Client\OAuthClient;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationCodeResult;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationRedirect;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Grant\AuthorizationCode\TransactionStore;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Metadata\MetadataResolver;
use Sritterkh\OAuth\Security\SecurityReport;
use Sritterkh\OAuth\Security\SecurityScorer;
use Sritterkh\OAuth\Token\TokenSet;
use Sritterkh\OpenIdConnect\AccessToken\JwtAccessTokenReader;
use Sritterkh\OpenIdConnect\Claims\ClaimSourceResolver;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Sritterkh\OpenIdConnect\Discovery\ProviderMetadata;
use Sritterkh\OpenIdConnect\Exception\InvalidAccessTokenException;
use Sritterkh\OpenIdConnect\Exception\InvalidIdTokenException;
use Sritterkh\OpenIdConnect\IdToken\IdToken;
use Sritterkh\OpenIdConnect\Login\InitiatedLogin;
use Sritterkh\OpenIdConnect\Login\LoginInitiation;
use Sritterkh\OpenIdConnect\Logout\BackChannelLogout;
use Sritterkh\OpenIdConnect\Logout\FrontChannelLogout;
use Sritterkh\OpenIdConnect\Logout\RpInitiatedLogout;
use Sritterkh\OpenIdConnect\Request\AuthenticationRequest;
use Sritterkh\OpenIdConnect\Security\OpenIdConnectSecurityCheck;
use Sritterkh\OpenIdConnect\Session\SessionManagement;
use Sritterkh\OpenIdConnect\UserInfo\UserInfo;
use Sritterkh\OpenIdConnect\UserInfo\UserInfoClient;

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
     * @throws OAuthException
     */
    public function providerMetadata(): ProviderMetadata
    {
        return $this->state->providerMetadata();
    }

    /**
     * Starts an authentication. Store the transaction of the result until the callback arrives.
     *
     * @throws OAuthException
     */
    public function authorize(AuthenticationRequest $request = new AuthenticationRequest()): AuthorizationRedirect
    {
        return $this->oauth->authorizationCode()->start($request->toAuthorizationRequest());
    }

    /**
     * Completes the authentication in the callback route.
     *
     * @throws OAuthException
     */
    public function handleCallback(ServerRequestInterface $request, TransactionStore $store): AuthenticationResult
    {
        return $this->result($this->oauth->authorizationCode()->complete($request, $store));
    }

    /**
     * @param ServerRequestInterface|array<string, string> $response
     *
     * @throws OAuthException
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
     * RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0).
     */
    public function logout(): RpInitiatedLogout
    {
        return new RpInitiatedLogout($this->state);
    }

    /**
     * Back-channel logout requests of the provider (OpenID Connect Back-Channel Logout 1.0).
     */
    public function backChannelLogout(): BackChannelLogout
    {
        return new BackChannelLogout($this->state);
    }

    /**
     * Front-channel logout requests of the provider (OpenID Connect Front-Channel Logout 1.0).
     */
    public function frontChannelLogout(): FrontChannelLogout
    {
        return new FrontChannelLogout($this->state);
    }

    /**
     * OpenID Connect Session Management 1.0.
     */
    public function sessionManagement(): SessionManagement
    {
        return new SessionManagement($this->state);
    }

    /**
     * The public keys of the client (client authentication and decryption keys), e.g. to register them at the
     * provider or to serve them at the client's "jwks_uri". Never contains private key material.
     *
     * @return array{keys: list<array<string, mixed>>}
     *
     * @throws OAuthException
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
        foreach ($this->configuration->client->extensions as $extension) {
            if ($extension instanceof Jar) {
                $references[] = $extension->key;
            }
        }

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
     * @throws OAuthException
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
     * @throws OAuthException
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
     * @throws OAuthException
     */
    public function refresh(AuthenticationResult $previous): AuthenticationResult
    {
        $tokens = $this->oauth->refreshTokens()->refresh($previous->tokens);
        $raw = $tokens->parameter('id_token');
        if (!\is_string($raw)) {
            return new AuthenticationResult($previous->idToken, $tokens, $previous->transaction, $previous->userInfo, $previous->sessionState, $this->accessTokenClaims($tokens));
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

        return new AuthenticationResult($idToken, $tokens, $previous->transaction, $previous->userInfo, $previous->sessionState, $this->accessTokenClaims($tokens));
    }

    /**
     * The claims of a JWT access token, if enabled; null if the access token has none for the client (logged).
     *
     * @return array<string, mixed>|null
     */
    private function accessTokenClaims(TokenSet $tokens): ?array
    {
        if (!$this->state->options->accessTokenClaims) {
            return null;
        }
        $context = $this->oauth->context;
        try {
            return new JwtAccessTokenReader($context->environment->jose, $this->state->providerKeys())->read(
                $tokens->accessToken,
                $context->configuration->issuer,
                $context->negotiated()->tokenSigningAlgorithms,
                $context->environment->clock->now(),
                $context->configuration->policy->maxClockSkew(),
            );
        } catch (InvalidAccessTokenException $exception) {
            $context->environment->logger->warning('{message}; claims of the access token are not available.', ['message' => $exception->getMessage()]);

            return null;
        }
    }

    private function result(AuthorizationCodeResult $result): AuthenticationResult
    {
        $raw = $result->tokens->parameter('id_token');
        if (!\is_string($raw)) {
            throw InvalidIdTokenException::because('the token response contains no ID token'); // @codeCoverageIgnore
        }

        $idToken = $this->validated($raw);
        $userInfo = null;
        if ($this->state->options->fetchUserInfo && $this->providerMetadata()->userInfoEndpoint() !== null && ($result->tokens->isBearer() || $result->tokens->isDpop())) {
            $userInfo = $this->userInfo($result->tokens, $idToken);
        }

        $sessionState = $result->responseParameters['session_state'] ?? null;

        return new AuthenticationResult($idToken, $result->tokens, $result->transaction, $userInfo, \is_string($sessionState) && $sessionState !== '' ? $sessionState : null, $this->accessTokenClaims($result->tokens));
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
