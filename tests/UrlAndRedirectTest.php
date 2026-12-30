<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use SiteProbe\Audit\AuditOptions;
use SiteProbe\Exceptions\InvalidUrlException;
use SiteProbe\Http\FakeHttpTransport;
use SiteProbe\Http\HttpResponse;
use SiteProbe\Http\NativeHttpTransport;
use SiteProbe\Http\UrlNormalizer;
use SiteProbe\SiteProbe;

final class UrlAndRedirectTest extends TestCase
{
    public function testUrlNormalizationAndDefaultPorts(): void
    {
        $this->assertSame('https://example.com/', UrlNormalizer::normalize('example.com'));
        $this->assertSame('https://example.com/docs/v2/', UrlNormalizer::normalize('HTTPS://Example.COM:443/docs/v1/../v2/'));
        $this->assertSame('http://example.com/status?check=1', UrlNormalizer::normalize('http://example.com:80/status?check=1#top'));
        $this->assertSame('https://api.example.com:8443/v1', UrlNormalizer::normalize('https://api.example.com:8443/v1'));
    }

    public function testInvalidSchemesRejected(): void
    {
        $this->assertThrows(InvalidUrlException::class, static fn () => UrlNormalizer::normalize(''));
        $this->assertThrows(InvalidUrlException::class, static fn () => UrlNormalizer::normalize('javascript:alert(1)'));
        $this->assertThrows(InvalidUrlException::class, static fn () => UrlNormalizer::normalize('ftp://files.example.com/a.zip'));
    }

    public function testRelativeRedirectResolution(): void
    {
        $base = 'https://example.com/app/v1/home';
        $this->assertSame('https://example.com/login', UrlNormalizer::resolve($base, '/login'));
        $this->assertSame('https://example.com/app/v2/dashboard', UrlNormalizer::resolve($base, '../v2/dashboard'));
        $this->assertSame('https://cdn.example.com/assets', UrlNormalizer::resolve($base, '//cdn.example.com/assets'));
        $this->assertSame('https://example.com/app/v1/home?page=2', UrlNormalizer::resolve($base, '?page=2'));
    }

    public function testRedirectChainHttpToHttpsUpgrade(): void
    {
        $http = new FakeHttpTransport([
            'http://example.com/' => new HttpResponse(
                url: 'http://example.com/',
                statusCode: 301,
                headers: ['Location' => 'https://example.com/'],
                latencyMs: 22.5,
            ),
            'https://example.com/' => new HttpResponse(
                url: 'https://example.com/',
                statusCode: 308,
                headers: ['Location' => '/en/'],
                latencyMs: 18.0,
            ),
            'https://example.com/en/' => new HttpResponse(
                url: 'https://example.com/en/',
                statusCode: 200,
                headers: ['Content-Type' => 'text/html; charset=utf-8'],
                body: '<!doctype html><html><title>OK</title></html>',
                latencyMs: 45.5,
            ),
        ]);

        $probe = new SiteProbe(http: $http);
        $chain = $probe->traceRedirects('http://example.com');

        $this->assertSame(2, $chain->redirectCount);
        $this->assertSame('https://example.com/en/', $chain->finalUrl);
        $this->assertTrue($chain->httpsUpgraded);
        $this->assertFalse($chain->httpsDowngraded);
        $this->assertFalse($chain->loopDetected);
        $this->assertSame(86.0, $chain->totalLatencyMs);
    }

    public function testRedirectLoopAndDowngradeDetection(): void
    {
        $http = new FakeHttpTransport([
            'https://loop.test/a' => new HttpResponse('https://loop.test/a', 302, ['Location' => 'http://loop.test/b'], '', 10.0),
            'http://loop.test/b' => new HttpResponse('http://loop.test/b', 302, ['Location' => 'https://loop.test/a'], '', 12.0),
        ]);

        $probe = new SiteProbe(http: $http);
        $chain = $probe->traceRedirects('https://loop.test/a');

        $this->assertTrue($chain->loopDetected);
        $this->assertTrue($chain->httpsDowngraded);
        $this->assertSame(1, $chain->redirectCount);
    }

    public function testMaxRedirectsExceeded(): void
    {
        $http = new FakeHttpTransport([
            'https://hops.test/1' => new HttpResponse('https://hops.test/1', 302, ['Location' => '/2']),
            'https://hops.test/2' => new HttpResponse('https://hops.test/2', 302, ['Location' => '/3']),
            'https://hops.test/3' => new HttpResponse('https://hops.test/3', 302, ['Location' => '/4']),
            'https://hops.test/4' => new HttpResponse('https://hops.test/4', 200),
        ]);

        $probe = new SiteProbe(http: $http);
        $chain = $probe->traceRedirects('https://hops.test/1', new AuditOptions(maxRedirects: 2));

        $this->assertTrue($chain->maxRedirectsExceeded);
        $this->assertSame(2, $chain->redirectCount);
        $this->assertSame('https://hops.test/3', $chain->finalUrl);
    }

    public function testRawHeaderParserHandlesMultipleValues(): void
    {
        $raw = [
            'HTTP/1.1 200 OK',
            'Content-Type: text/html; charset=UTF-8',
            'Set-Cookie: sid=abc; Secure; HttpOnly',
            'Set-Cookie: prefs=dark; SameSite=Lax',
            'X-Robots-Tag: noindex',
        ];

        [$version, $status, $headers] = NativeHttpTransport::parseRawHeaders($raw);

        $this->assertSame('1.1', $version);
        $this->assertSame(200, $status);
        $this->assertSame(2, count($headers['set-cookie']));
        $this->assertSame('text/html; charset=UTF-8', $headers['content-type'][0]);
    }
}
