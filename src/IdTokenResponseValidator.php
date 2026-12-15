<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect;

use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\JsonResponse;
use Sritterkh\OAuth\Pipeline\TokenResponseValidator;
use Sritterkh\OpenIdConnect\Exception\InvalidIdTokenException;

/**
 * Validates the ID token of every token response. For the authorization code grant, an ID token is mandatory and
 * must match the nonce, max_age and acr requirements of the transaction.
 *
 * @internal
 */
final class IdTokenResponseValidator implements TokenResponseValidator
{
    public function __construct(private readonly OpenIdConnectState $state) {}

    public function validateTokenResponse(JsonResponse $response, ?AuthorizationTransaction $transaction): void
    {
        $idToken = $response->string('id_token');

        if ($idToken === null) {
            if ($transaction !== null) {
                throw InvalidIdTokenException::because('the token response contains no ID token');
            }

            return;
        }

        $requiredAcr = $transaction?->string(AuthenticationRequestContributor::REQUIRED_ACR);
        $expectations = $this->state->expectations(
            $transaction?->string(AuthenticationRequestContributor::NONCE),
            $transaction?->integer(AuthenticationRequestContributor::MAX_AGE),
            $requiredAcr === null ? [] : explode(' ', $requiredAcr),
            $response->string('access_token'),
        );

        $this->state->remember($this->state->idTokenValidator()->validate($idToken, $expectations));
    }
}
