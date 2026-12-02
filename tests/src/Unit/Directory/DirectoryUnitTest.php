<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Unit\Directory;

use Drupal\Tests\UnitTestCase;
use Drupal\web_bot_auth\Directory\BoundedSink;
use Drupal\web_bot_auth\Directory\CacheLifetime;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\InvalidAgentUrlException;
use Drupal\web_bot_auth\Directory\IpAddressPolicy;
use Drupal\web_bot_auth\Directory\UriNormalizer;
use Drupal\web_bot_auth\HttpSignature\ContentDigest;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * Tests discovery URLs, the SSRF address policy and cache lifetimes.
 */
#[Group('web_bot_auth')]
#[CoversClass(DiscoveryTarget::class)]
#[CoversClass(UriNormalizer::class)]
#[CoversClass(IpAddressPolicy::class)]
#[CoversClass(CacheLifetime::class)]
#[CoversClass(BoundedSink::class)]
#[CoversClass(ContentDigest::class)]
final class DirectoryUnitTest extends UnitTestCase {

  /**
   * Signature-Agent values and where they lead.
   */
  #[DataProvider('targets')]
  public function testTargets(string $value, string $fetch, string $identifier, bool $wellKnown, bool $legacy): void {
    $target = DiscoveryTarget::fromMemberValue($value);
    $this->assertSame($fetch, $target->fetchUrl);
    $this->assertSame($identifier, $target->identifier);
    $this->assertSame($wellKnown, $target->wellKnown);
    $this->assertSame($legacy, $target->legacyOrigin);
  }

  /**
   * Provides targets.
   *
   * @return array<string, array{0: string, 1: string, 2: string, 3: bool, 4: bool}>
   *   Value, fetch URL, identifier, well-known, legacy origin form.
   */
  public static function targets(): array {
    $wellKnown = 'https://agent.example/.well-known/http-message-signatures-directory';
    return [
      'bare origin' => ['https://agent.example', $wellKnown, $wellKnown, TRUE, TRUE],
      'origin with slash, uppercase host, default port' => [
        'https://AGENT.example:443/',
        $wellKnown,
        $wellKnown,
        TRUE,
        TRUE,
      ],
      'explicit well-known' => [$wellKnown, $wellKnown, $wellKnown, TRUE, FALSE],
      'direct JWK Set' => [
        'https://agent.example/keys/jwks.json',
        'https://agent.example/keys/jwks.json',
        'https://agent.example/keys/jwks.json',
        FALSE,
        FALSE,
      ],
      'query fetched but dropped from identifier' => [
        'https://agent.example/jwks?v=2',
        'https://agent.example/jwks?v=2',
        'https://agent.example/jwks',
        FALSE,
        FALSE,
      ],
      'fragment never fetched' => [
        'https://agent.example/jwks#k',
        'https://agent.example/jwks',
        'https://agent.example/jwks',
        FALSE,
        FALSE,
      ],
      'dot segments and percent-encoding normalized' => [
        'https://agent.example/a/./b/../%7ekeys/%2fx',
        'https://agent.example/a/~keys/%2Fx',
        'https://agent.example/a/~keys/%2Fx',
        FALSE,
        FALSE,
      ],
      'trailing dot on host' => ['https://agent.example./', $wellKnown, $wellKnown, TRUE, TRUE],
      // The fetched URL is rebuilt from the checked host, never sent on as
      // given: cURL would treat "agent.example." as another name and look
      // it up itself (review finding H1).
      'trailing dot on host, direct JWK Set' => [
        'https://agent.example./jwks.json',
        'https://agent.example/jwks.json',
        'https://agent.example/jwks.json',
        FALSE,
        FALSE,
      ],
      'uppercase host, trailing dot, default port, query' => [
        'https://AGENT.Example.:443/jwks?v=2',
        'https://agent.example/jwks?v=2',
        'https://agent.example/jwks',
        FALSE,
        FALSE,
      ],
      'internationalized name in its ASCII form' => [
        'https://XN--BCHER-KVA.example/jwks',
        'https://xn--bcher-kva.example/jwks',
        'https://xn--bcher-kva.example/jwks',
        FALSE,
        FALSE,
      ],
      'IPv6 literal' => [
        'https://[2001:DB8::0001]/jwks',
        'https://[2001:db8::1]/jwks',
        'https://[2001:db8::1]/jwks',
        FALSE,
        FALSE,
      ],
    ];
  }

  /**
   * Values that are never fetched.
   */
  #[DataProvider('invalidTargets')]
  public function testInvalidTargets(string $value): void {
    $this->expectException(InvalidAgentUrlException::class);
    DiscoveryTarget::fromMemberValue($value);
  }

  /**
   * Provides values that are never fetched.
   *
   * @return array<string, array{0: string}>
   *   The values.
   */
  public static function invalidTargets(): array {
    return [
      'plain http' => ['http://agent.example'],
      'relative' => ['/jwks'],
      'other scheme' => ['file:///etc/passwd'],
      'other port' => ['https://agent.example:8443/jwks'],
      'credentials' => ['https://user:pass@agent.example/'],
      'single-label host' => ['https://intranet/'],
      'underscore host' => ['https://bad_host.example/'],
      'space' => ['https://agent.example/a b'],
      'control character' => ["https://agent.example/\x00"],
      'non-ascii' => ['https://agënt.example/'],
      'too long' => ['https://agent.example/' . str_repeat('a', 2048)],
      'empty' => [''],
      'invalid IPv6' => ['https://[::zz]/'],
      // Host spellings cURL or inet_aton() would read differently from the
      // name that was checked.
      'two trailing dots' => ['https://agent.example../jwks'],
      'numeric last label' => ['https://127.1/jwks'],
      'hexadecimal IPv4' => ['https://0x7f.0.0.1/jwks'],
      'hexadecimal last label' => ['https://0x7f.0.0.0x1/jwks'],
      'hexadecimal IPv4 in one label' => ['https://example.0x7f000001/jwks'],
      'octal IPv4' => ['https://0177.0.0.1/jwks'],
      'decimal IPv4' => ['https://2130706433/jwks'],
      'percent-encoded host' => ['https://agent%2eexample/jwks'],
      'Unicode host' => ['https://bücher.example/jwks'],
      'backslash' => ['https://agent.example\\@internal.example/'],
    ];
  }

  /**
   * An identifier that is stored reads back as itself.
   *
   * A known agent's identifier is normalized each time the agent is saved,
   * imported or has its directory warmed, so one that normalized to
   * something else the second time would change under its owner.
   */
  public function testStoredIdentifiersAreStable(): void {
    $values = [
      'https://agent.example',
      'https://Agent.Example.:443/',
      'https://agent.example/keys.json?v=2',
      'https://agent.example/a/../%7Ekeys#section',
      'https://agent.example/.well-known/http-message-signatures-directory?v=1',
      // A front page reached through a query or fragment: without them it
      // is a bare origin, which stands for the well-known directory.
      'https://agent.example/?v=2',
      'https://agent.example?v=2',
      'https://agent.example#keys',
      'https://agent.example/#',
    ];
    $stored = [];
    foreach ($values as $value) {
      try {
        $identifier = DiscoveryTarget::normalizeIdentifier($value);
      }
      catch (InvalidAgentUrlException) {
        continue;
      }
      $this->assertSame($identifier, DiscoveryTarget::normalizeIdentifier($identifier), $value . ' is stored as an identifier that changes when it is saved again.');
      $stored[] = $value;
    }
    $this->assertSame(array_slice($values, 0, 5), $stored);
    // Requests are another matter: draft -01 fetches such a URL as sent.
    $this->assertSame('https://agent.example/?v=2', DiscoveryTarget::fromMemberValue('https://agent.example/?v=2')->fetchUrl);
  }

  /**
   * RFC 3986 section 5.2.4 examples.
   */
  public function testRemoveDotSegments(): void {
    $this->assertSame('/a/g', UriNormalizer::removeDotSegments('/a/b/c/./../../g'));
    $this->assertSame('mid/6', UriNormalizer::removeDotSegments('mid/content=5/../6'));
    $this->assertSame('/', UriNormalizer::removeDotSegments('/..'));
    $this->assertSame('/a/', UriNormalizer::removeDotSegments('/a/b/..'));
    $this->assertSame('/a/b/', UriNormalizer::removeDotSegments('/a/b/.'));
  }

  /**
   * The SSRF address policy.
   */
  #[DataProvider('addresses')]
  public function testAddressPolicy(string $address, bool $allowed): void {
    $this->assertSame($allowed, (new IpAddressPolicy())->isAllowed($address));
  }

  /**
   * Provides addresses.
   *
   * @return array<string, array{0: string, 1: bool}>
   *   The address and whether a fetch may connect to it.
   */
  public static function addresses(): array {
    return [
      'public IPv4' => ['8.8.8.8', TRUE],
      'just outside 172.16/12' => ['172.32.0.1', TRUE],
      'public IPv6' => ['2606:4700::1111', TRUE],
      'loopback' => ['127.0.0.1', FALSE],
      'loopback, other address' => ['127.8.9.10', FALSE],
      'private 10/8' => ['10.1.2.3', FALSE],
      'private 172.16/12' => ['172.20.1.1', FALSE],
      'private 192.168/16' => ['192.168.1.1', FALSE],
      'cloud metadata' => ['169.254.169.254', FALSE],
      'carrier-grade NAT' => ['100.64.0.1', FALSE],
      'this network' => ['0.0.0.0', FALSE],
      'broadcast' => ['255.255.255.255', FALSE],
      'multicast' => ['224.0.0.1', FALSE],
      'documentation' => ['203.0.113.7', FALSE],
      'benchmarking' => ['198.18.0.1', FALSE],
      'IPv6 loopback' => ['::1', FALSE],
      'IPv6 unspecified' => ['::', FALSE],
      'IPv4-mapped loopback' => ['::ffff:127.0.0.1', FALSE],
      'IPv4-mapped public' => ['::ffff:8.8.8.8', TRUE],
      'IPv4-compatible loopback' => ['::127.0.0.1', FALSE],
      'NAT64 to loopback' => ['64:ff9b::7f00:1', FALSE],
      'NAT64 to public' => ['64:ff9b::808:808', TRUE],
      'local NAT64 to private' => ['64:ff9b:1::a00:1', FALSE],
      // RFC 8215 prefixes are not global, and a /48 does not carry the IPv4
      // address in the last 32 bits, so the whole range is refused.
      'local NAT64 to public' => ['64:ff9b:1::808:808', FALSE],
      'local NAT64, /48 layout' => ['64:ff9b:1:808:8:800::', FALSE],
      '6to4 to loopback' => ['2002:7f00:1::', FALSE],
      '6to4 to public' => ['2002:808:808::', TRUE],
      'link-local' => ['fe80::1', FALSE],
      'unique local' => ['fd12:3456::1', FALSE],
      'site-local' => ['fec0::1', FALSE],
      'IPv6 multicast' => ['ff02::1', FALSE],
      'IPv6 documentation' => ['2001:db8::1', FALSE],
      'Teredo' => ['2001::1', FALSE],
      'outside global unicast' => ['4000::1', FALSE],
      'not an address' => ['agent.example', FALSE],
    ];
  }

  /**
   * The settings.php escape hatch.
   */
  public function testAllowedRanges(): void {
    $policy = new IpAddressPolicy(['192.0.2.0/24', 'fd00::/8']);
    $this->assertTrue($policy->isAllowed('192.0.2.10'));
    $this->assertTrue($policy->isAllowed('fd00::5'));
    $this->assertTrue($policy->isAllowed('::ffff:192.0.2.10'));
    $this->assertFalse($policy->isAllowed('127.0.0.1'));
  }

  /**
   * Cache lifetimes are taken from HTTP caching headers, within bounds.
   *
   * @param array<string, string> $headers
   *   The response headers.
   * @param int $expected
   *   The expected lifetime, in seconds.
   */
  #[DataProvider('lifetimes')]
  public function testCacheLifetime(array $headers, int $expected): void {
    $now = 1_800_000_000;
    $this->assertSame($expected, CacheLifetime::fromResponse(new Response(200, $headers), $now, 300, 3600, 86400));
  }

  /**
   * Provides lifetimes.
   *
   * @return array<string, array{0: array<string, string>, 1: int}>
   *   Headers and the expected lifetime.
   */
  public static function lifetimes(): array {
    $now = 1_800_000_000;
    return [
      'none given' => [[], 3600],
      'max-age' => [['Cache-Control' => 'public, max-age=7200'], 7200],
      'max-age minus age' => [['Cache-Control' => 'max-age=7200', 'Age' => '600'], 6600],
      'max-age above the maximum' => [['Cache-Control' => 'max-age=31536000'], 86400],
      'max-age below the minimum' => [['Cache-Control' => 'max-age=10'], 300],
      'no-store' => [['Cache-Control' => 'no-store, no-transform'], 300],
      'no-cache' => [['Cache-Control' => 'no-cache'], 300],
      'expires' => [
        ['Expires' => gmdate('D, d M Y H:i:s', $now + 1800) . ' GMT', 'Date' => gmdate('D, d M Y H:i:s', $now) . ' GMT'],
        1800,
      ],
      'invalid expires' => [['Expires' => '0'], 300],
      'max-age wins over expires' => [
        ['Cache-Control' => 'max-age=600', 'Expires' => gmdate('D, d M Y H:i:s', $now + 50000) . ' GMT'],
        600,
      ],
      'garbage max-age' => [['Cache-Control' => 'max-age=soon'], 3600],
    ];
  }

  /**
   * Retry-After in seconds and as a date.
   */
  public function testRetryAfter(): void {
    $now = 1_800_000_000;
    $this->assertSame(120, CacheLifetime::retryAfter(new Response(503, ['Retry-After' => '120']), $now));
    $this->assertSame(60, CacheLifetime::retryAfter(new Response(503, ['Retry-After' => gmdate('D, d M Y H:i:s', $now + 60) . ' GMT']), $now));
    $this->assertNull(CacheLifetime::retryAfter(new Response(503), $now));
  }

  /**
   * The sink refuses bytes past its limit.
   */
  public function testBoundedSink(): void {
    $sink = new BoundedSink(10);
    $this->assertSame(6, $sink->write('123456'));
    $this->assertSame(0, $sink->write('78901'));
    $this->assertTrue($sink->overflowed());
    $this->assertSame('123456', $sink->contents());
    $this->assertSame(0, $sink->write('1'));
  }

  /**
   * Content-Digest checks (RFC 9530).
   */
  public function testContentDigest(): void {
    $body = '{"hello": "world"}';
    $sha256 = 'sha-256=:' . base64_encode(hash('sha256', $body, TRUE)) . ':';
    $sha512 = 'sha-512=:' . base64_encode(hash('sha512', $body, TRUE)) . ':';
    $this->assertTrue(ContentDigest::matches($sha256, $body));
    $this->assertTrue(ContentDigest::matches($sha512 . ', ' . $sha256, $body));
    // RFC 9421 appendix B.2 test-request digest.
    $this->assertTrue(ContentDigest::matches('sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:', $body));
    $this->assertFalse(ContentDigest::matches($sha256, $body . ' '));
    $this->assertFalse(ContentDigest::matches($sha256 . ', sha-512=:AAAA:', $body), 'Every supported digest must match.');
    $this->assertFalse(ContentDigest::matches('md5=:AAAA:', $body), 'Unsupported algorithms alone prove nothing.');
    $this->assertFalse(ContentDigest::matches('sha-256="not bytes"', $body));
    $this->assertFalse(ContentDigest::matches('not a dictionary (', $body));
  }

}
