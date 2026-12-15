<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Tests\Discovery;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuthTestKit\Http\RoutingHttpClient;
use Sritterkh\OAuthTestKit\TestEnvironment;
use Sritterkh\OpenIdConnect\Discovery\WebFinger;

#[CoversClass(WebFinger::class)]
final class WebFingerTest extends TestCase
{
    /**
     * OpenID Connect Discovery 1.0, appendix A.
     */
    #[Test]
    #[TestWith(['joe@example.com', 'acct:joe@example.com'])]
    #[TestWith(['acct:joe@example.com', 'acct:joe@example.com'])]
    #[TestWith(['example.com', 'https://example.com'])]
    #[TestWith(['example.com:8080/joe', 'https://example.com:8080/joe'])]
    #[TestWith(['https://example.com/joe#fragment', 'https://example.com/joe'])]
    #[TestWith(['joe@example.com/path', 'https://joe@example.com/path'])]
    #[TestWith(['  https://example.com  ', 'https://example.com'])]
    public function userInputIsNormalized(string $input, string $resource): void
    {
        self::assertSame($resource, WebFinger::normalize($input));
    }

    #[Test]
    public function emptyInputIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        WebFinger::normalize(' ');
    }

    #[Test]
    public function theIssuerIsDiscovered(): void
    {
        $http = new RoutingHttpClient()->respond('GET', 'https://example.com/.well-known/webfinger', 200, [
            'subject' => 'acct:joe@example.com',
            'links' => [['rel' => 'other', 'href' => 'https://x.example'], ['rel' => WebFinger::ISSUER_RELATION, 'href' => 'https://server.example.com']],
        ]);

        $issuer = new WebFinger(new TestEnvironment($http)->environment)->discoverIssuer('joe@example.com');

        self::assertSame('https://server.example.com', $issuer);
        parse_str($http->requests[0]->getUri()->getQuery(), $query);
        self::assertSame(['resource' => 'acct:joe@example.com', 'rel' => WebFinger::ISSUER_RELATION], $query);
    }

    #[Test]
    public function portsAreKeptForUrls(): void
    {
        $http = new RoutingHttpClient()->respond('GET', 'https://example.com:8443/.well-known/webfinger', 200, ['links' => [['rel' => WebFinger::ISSUER_RELATION, 'href' => 'https://example.com:8443']]]);

        self::assertSame('https://example.com:8443', new WebFinger(new TestEnvironment($http)->environment)->discoverIssuer('example.com:8443'));
    }

    #[Test]
    public function responsesWithoutIssuerAreRejected(): void
    {
        $http = new RoutingHttpClient()->respond('GET', 'https://example.com/.well-known/webfinger', 200, ['links' => [['rel' => WebFinger::ISSUER_RELATION, 'href' => 'http://insecure.example']]]);

        $this->expectException(InvalidResponseException::class);

        new WebFinger(new TestEnvironment($http)->environment)->discoverIssuer('joe@example.com');
    }

    #[Test]
    public function invalidHostsAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new WebFinger(new TestEnvironment()->environment)->discoverIssuer('joe@exa mple.com');
    }
}
