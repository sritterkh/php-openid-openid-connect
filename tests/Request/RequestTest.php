<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Request;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OpenIdConnect\Claims\ClaimsRequest;
use Sritterkh\OpenIdConnect\Request\AuthenticationRequest;
use Sritterkh\OpenIdConnect\Request\EapAcr;
use Sritterkh\OpenIdConnect\Request\Prompt;

#[CoversClass(AuthenticationRequest::class)]
#[CoversClass(ClaimsRequest::class)]
#[CoversClass(EapAcr::class)]
final class RequestTest extends TestCase
{
    #[Test]
    public function allOptionsAreTranslatedIntoParameters(): void
    {
        $request = new AuthenticationRequest()
            ->withScopes('profile', 'email', 'profile')
            ->withPrompt(Prompt::Login, Prompt::Consent, Prompt::Login)
            ->withMaxAge(300)
            ->withLoginHint('alice@example.org')
            ->withIdTokenHint('previous.id.token')
            ->withAcrValues('phr', 'pwd')
            ->withUiLocales('de-DE', 'en')
            ->withRedirectUri('https://rp.example/other')
            ->withParameter('display', 'page')
            ->withRequiredAcr(EapAcr::PHISHING_RESISTANT)
            ->toAuthorizationRequest();

        self::assertSame(['profile', 'email'], $request->scopes);
        self::assertSame('https://rp.example/other', $request->redirectUri);
        self::assertSame([
            'display' => 'page',
            'prompt' => 'login consent',
            'max_age' => '300',
            'login_hint' => 'alice@example.org',
            'id_token_hint' => 'previous.id.token',
            'acr_values' => 'phr pwd',
            'ui_locales' => 'de-DE en',
            'claims' => '{"id_token":{"acr":{"essential":true,"values":["phr"]}}}',
        ], $request->parameters);
    }

    #[Test]
    public function registrationUsesPromptCreate(): void
    {
        self::assertSame(['prompt' => 'create'], new AuthenticationRequest()->forRegistration()->toAuthorizationRequest()->parameters);
        self::assertSame([], new AuthenticationRequest()->toAuthorizationRequest()->parameters);
    }

    #[Test]
    public function requestsAreImmutable(): void
    {
        $request = new AuthenticationRequest();
        $request->withMaxAge(10)->withClaims(ClaimsRequest::create()->withUserInfoClaim('email'));

        self::assertNull($request->maxAge);
        self::assertNull($request->claims);
    }

    #[Test]
    public function promptNoneCannotBeCombined(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AuthenticationRequest()->withPrompt(Prompt::None, Prompt::Login);
    }

    #[Test]
    public function maxAgeMustNotBeNegative(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AuthenticationRequest()->withMaxAge(-1);
    }

    #[Test]
    public function claimsRequestsAreEncodedAsSpecified(): void
    {
        $claims = ClaimsRequest::create()
            ->withUserInfoClaim('email', essential: true)
            ->withUserInfoClaim('picture')
            ->withIdTokenClaim('auth_time', essential: true)
            ->withIdTokenClaim('sub', value: '248289761001');

        self::assertSame(
            '{"id_token":{"auth_time":{"essential":true},"sub":{"value":"248289761001"}},"userinfo":{"email":{"essential":true},"picture":null}}',
            $claims->toJson(),
        );
        self::assertFalse($claims->isEmpty());
        self::assertTrue(ClaimsRequest::create()->isEmpty());
        self::assertSame('{}', ClaimsRequest::create()->toJson());
    }

    #[Test]
    public function requiredAcrNeedsAValue(): void
    {
        $this->expectException(InvalidArgumentException::class);

        ClaimsRequest::create()->withRequiredAcr();
    }

    /**
     * @param list<string> $expected
     */
    #[Test]
    #[TestWith(['{"id_token":{"acr":{"essential":true,"values":["phr","phrh"]}}}', ['phr', 'phrh']])]
    #[TestWith(['{"id_token":{"acr":{"essential":true,"value":"phr"}}}', ['phr']])]
    #[TestWith(['{"id_token":{"acr":{"values":["phr"]}}}', []])]
    #[TestWith(['{"userinfo":{"acr":{"essential":true}}}', []])]
    #[TestWith(['not json', []])]
    #[TestWith([null, []])]
    public function essentialAcrValuesAreExtracted(?string $json, array $expected): void
    {
        self::assertSame($expected, ClaimsRequest::requiredAcrFromJson($json));
    }

    #[Test]
    public function eapAcrValuesAreCompared(): void
    {
        self::assertTrue(EapAcr::satisfies('phr', ['phr']));
        self::assertTrue(EapAcr::satisfies('phrh', ['phr']));
        self::assertFalse(EapAcr::satisfies('phr', ['phrh']));
        self::assertFalse(EapAcr::satisfies(null, ['phr']));
        self::assertTrue(EapAcr::satisfies('urn:mace:incommon:iap:silver', ['urn:mace:incommon:iap:silver']));
    }

    #[Test]
    public function stepUpChallengesOfResourceServersBecomeAuthenticationRequests(): void
    {
        $request = AuthenticationRequest::forStepUp(new \Sritterkh\OAuth\Bearer\BearerError('insufficient_user_authentication', ['acr_values' => 'phr', 'max_age' => '60']))->toAuthorizationRequest();
        self::assertSame('60', $request->parameters['max_age']);
        self::assertStringContainsString('"acr":{"essential":true,"values":["phr"]}', $request->parameters['claims']);

        self::assertSame([], AuthenticationRequest::forStepUp(new \Sritterkh\OAuth\Bearer\BearerError('insufficient_user_authentication', []))->toAuthorizationRequest()->parameters);
    }

    #[Test]
    public function authorizationDetailsCanBeRequestedDuringLogin(): void
    {
        $request = new AuthenticationRequest()->withAuthorizationDetails(\Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails::of(['type' => 'payment_initiation']));

        self::assertSame('[{"type":"payment_initiation"}]', $request->toAuthorizationRequest()->parameters['authorization_details']);
    }
}
