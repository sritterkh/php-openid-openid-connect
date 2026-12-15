<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Login;

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\IssuerMismatchException;
use Sritterkh\OpenIdConnect\Login\InitiatedLogin;
use Sritterkh\OpenIdConnect\Login\LoginInitiation;
use Sritterkh\OpenIdConnect\Tests\Fixtures\TestProvider;

#[CoversClass(LoginInitiation::class)]
#[CoversClass(InitiatedLogin::class)]
final class LoginInitiationTest extends TestCase
{
    #[Test]
    public function validRequestsYieldAnAuthenticationRequest(): void
    {
        $login = $this->provider()->relyingParty()->initiateLogin(self::get(['iss' => TestProvider::ISSUER, 'login_hint' => 'alice', 'target_link_uri' => 'https://rp.example/account']));

        self::assertSame('alice', $login->loginHint);
        self::assertSame('https://rp.example/account', $login->targetLinkUri);
        self::assertSame('alice', $login->authenticationRequest()->loginHint);
    }

    #[Test]
    public function postRequestsAndMinimalParametersAreSupported(): void
    {
        $request = new ServerRequest('POST', 'https://rp.example/login')->withParsedBody(['iss' => TestProvider::ISSUER]);

        $login = new LoginInitiation(TestProvider::ISSUER, [])->handle($request);

        self::assertNull($login->loginHint);
        self::assertNull($login->targetLinkUri);
        self::assertNull($login->authenticationRequest()->loginHint);
    }

    #[Test]
    public function otherIssuersAreRejected(): void
    {
        $this->expectException(IssuerMismatchException::class);

        new LoginInitiation(TestProvider::ISSUER, [])->handle(self::get(['iss' => 'https://evil.example']));
    }

    #[Test]
    #[TestWith(['https://evil.example/account'])]
    #[TestWith(['https://rp.example.evil.example/'])]
    #[TestWith(['http://rp.example/account'])]
    #[TestWith(['https://rp.example\\@evil.example'])]
    #[TestWith(['javascript:alert(1)'])]
    public function targetsOutsideTheAllowedPrefixesAreRejected(string $target): void
    {
        $this->expectException(InvalidResponseException::class);

        new LoginInitiation(TestProvider::ISSUER, ['https://rp.example'])->handle(self::get(['iss' => TestProvider::ISSUER, 'target_link_uri' => $target]));
    }

    #[Test]
    public function theExactPrefixIsAllowed(): void
    {
        self::assertSame('https://rp.example', new LoginInitiation(TestProvider::ISSUER, ['https://rp.example/'])->handle(self::get(['iss' => TestProvider::ISSUER, 'target_link_uri' => 'https://rp.example']))->targetLinkUri);
    }

    private function provider(): TestProvider
    {
        return new TestProvider();
    }

    /**
     * @param array<string, string> $parameters
     */
    private static function get(array $parameters): ServerRequest
    {
        return new ServerRequest('GET', 'https://rp.example/login?' . http_build_query($parameters))->withQueryParams($parameters);
    }
}
