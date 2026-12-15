<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Request;

use InvalidArgumentException;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Bearer\BearerError;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationRequest;
use Sritterkh\OpenIdConnect\Claims\ClaimsRequest;

/**
 * An OpenID Connect authentication request (Core 1.0, section 3.1.2.1). Immutable.
 *
 * "openid" is always requested; "nonce" is generated automatically.
 */
final class AuthenticationRequest
{
    /**
     * @param list<string>|null     $scopes     null: the scopes of the configuration
     * @param list<Prompt>          $prompt
     * @param list<string>          $acrValues  requested (voluntary) authentication context classes
     * @param list<string>          $uiLocales
     * @param array<string, string> $parameters further parameters
     */
    public function __construct(
        public readonly ?array $scopes = null,
        public readonly array $prompt = [],
        public readonly ?int $maxAge = null,
        public readonly ?string $loginHint = null,
        public readonly ?string $idTokenHint = null,
        public readonly array $acrValues = [],
        public readonly array $uiLocales = [],
        public readonly ?ClaimsRequest $claims = null,
        public readonly ?string $redirectUri = null,
        public readonly array $parameters = [],
    ) {
        if (\in_array(Prompt::None, $prompt, true) && \count($prompt) > 1) {
            throw new InvalidArgumentException('prompt=none cannot be combined with other prompt values.');
        }
        if ($maxAge !== null && $maxAge < 0) {
            throw new InvalidArgumentException('max_age must not be negative.');
        }
    }

    public function withScopes(string ...$scopes): self
    {
        return new self(
            array_values(array_unique($scopes)),
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            $this->claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    public function withPrompt(Prompt ...$prompt): self
    {
        return new self(
            $this->scopes,
            array_values(array_unique($prompt, \SORT_REGULAR)),
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            $this->claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    /**
     * Requests the registration page (prompt=create).
     */
    public function forRegistration(): self
    {
        return $this->withPrompt(Prompt::Create);
    }

    public function withMaxAge(int $seconds): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $seconds,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            $this->claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    public function withLoginHint(string $loginHint): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            $this->claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    public function withIdTokenHint(string $idToken): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $idToken,
            $this->acrValues,
            $this->uiLocales,
            $this->claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    /**
     * Requests authentication context classes voluntarily; check {@see \Sritterkh\OpenIdConnect\IdToken\IdToken::acr()}.
     */
    public function withAcrValues(string ...$acrValues): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            array_values($acrValues),
            $this->uiLocales,
            $this->claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    /**
     * Requires one of the authentication context classes; the login fails if the provider does not achieve it.
     */
    public function withRequiredAcr(string ...$acrValues): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            ($this->claims ?? ClaimsRequest::create())->withRequiredAcr(...$acrValues),
            $this->redirectUri,
            $this->parameters,
        );
    }

    public function withUiLocales(string ...$locales): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            array_values($locales),
            $this->claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    public function withClaims(ClaimsRequest $claims): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            $claims,
            $this->redirectUri,
            $this->parameters,
        );
    }

    public function withRedirectUri(string $redirectUri): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            $this->claims,
            $redirectUri,
            $this->parameters,
        );
    }

    /**
     * The authentication a resource server asked for in an "insufficient_user_authentication" challenge (RFC 9470):
     * its acr values are required, and its max_age is applied.
     *
     * ```php
     * $challenge = BearerError::fromResponse($apiResponse);
     * if ($challenge?->isInsufficientUserAuthentication()) {
     *     $redirect = $rp->authorize(AuthenticationRequest::forStepUp($challenge));
     * }
     * ```
     */
    public static function forStepUp(BearerError $challenge): self
    {
        $request = new self();
        if ($challenge->acrValues() !== []) {
            $request = $request->withRequiredAcr(...$challenge->acrValues());
        }
        $maxAge = $challenge->maxAge();

        return $maxAge !== null ? $request->withMaxAge($maxAge) : $request;
    }

    /**
     * Requests fine-grained permissions (RFC 9396), e.g. for a payment confirmed during login.
     */
    public function withAuthorizationDetails(AuthorizationDetails $details): self
    {
        return $this->withParameter('authorization_details', $details->toJson());
    }

    public function withParameter(string $name, string $value): self
    {
        return new self(
            $this->scopes,
            $this->prompt,
            $this->maxAge,
            $this->loginHint,
            $this->idTokenHint,
            $this->acrValues,
            $this->uiLocales,
            $this->claims,
            $this->redirectUri,
            [...$this->parameters, $name => $value],
        );
    }

    /**
     * Translates the request into OAuth authorization request parameters.
     */
    public function toAuthorizationRequest(): AuthorizationRequest
    {
        $parameters = array_filter([
            'prompt' => $this->prompt === [] ? null : implode(' ', array_map(static fn(Prompt $prompt): string => $prompt->value, $this->prompt)),
            'max_age' => $this->maxAge === null ? null : (string) $this->maxAge,
            'login_hint' => $this->loginHint,
            'id_token_hint' => $this->idTokenHint,
            'acr_values' => $this->acrValues === [] ? null : implode(' ', $this->acrValues),
            'ui_locales' => $this->uiLocales === [] ? null : implode(' ', $this->uiLocales),
            'claims' => $this->claims === null || $this->claims->isEmpty() ? null : $this->claims->toJson(),
        ], static fn(?string $value): bool => $value !== null);

        return new AuthorizationRequest($this->scopes, $this->redirectUri, [...$this->parameters, ...$parameters]);
    }
}
