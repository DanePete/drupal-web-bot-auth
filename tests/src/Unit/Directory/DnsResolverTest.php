<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Unit\Directory;

// cspell:ignore dagent
use Drupal\Core\Site\Settings;
use Drupal\Tests\UnitTestCase;
use Drupal\Tests\web_bot_auth\Traits\LocalServersTrait;
use Drupal\web_bot_auth\Directory\BoundedDnsResolver;
use Drupal\web_bot_auth\Directory\DnsMessage;
use Drupal\web_bot_auth\Directory\SystemHostResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;

/**
 * Tests the bounded stub resolver and the DNS messages it reads.
 */
#[Group('web_bot_auth')]
#[CoversClass(BoundedDnsResolver::class)]
#[CoversClass(DnsMessage::class)]
final class DnsResolverTest extends UnitTestCase {

  use LocalServersTrait;

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    $this->stopServers();
    parent::tearDown();
  }

  /**
   * Builds a response to a query from DnsMessage::query().
   *
   * @param int $id
   *   The response ID.
   * @param string $question
   *   The question section.
   * @param string $answers
   *   The answer records.
   * @param int $count
   *   How many answers there are.
   * @param int $flags
   *   The header flags.
   */
  private static function response(int $id, string $question, string $answers, int $count, int $flags = 0x8180): string {
    return pack('nnnnnn', $id, $flags, 1, $count, 0, 0) . $question . $answers;
  }

  /**
   * Responses are read strictly; anything odd is ignored, never followed.
   */
  public function testMessages(): void {
    $query = DnsMessage::query(0x1234, 'agent.example', DnsMessage::TYPE_A);
    // The question, without the EDNS record that follows it.
    $question = substr($query, 12, strlen("\x05agent\x07example\x00") + 4);
    $a = "\xC0\x0C" . pack('nnNn', 1, 1, 60, 4) . inet_pton('192.0.2.10');

    $parsed = DnsMessage::parse(self::response(0x1234, $question, $a, 1), 0x1234, 'agent.example', DnsMessage::TYPE_A);
    $this->assertSame(['rcode' => 0, 'truncated' => FALSE, 'addresses' => ['192.0.2.10']], $parsed);

    $cases = [
      'wrong ID' => self::response(0x1235, $question, $a, 1),
      'a query, not a response' => self::response(0x1234, $question, $a, 1, 0x0100),
      'another opcode' => self::response(0x1234, $question, $a, 1, 0x8980),
      'too short' => "\x12\x34\x81",
      'record longer than the packet' => self::response(0x1234, $question, "\xC0\x0C" . pack('nnNn', 1, 1, 60, 40) . inet_pton('192.0.2.10'), 1),
      'pointer to itself' => self::response(0x1234, $question, "\xC0\x1F" . pack('nnNn', 1, 1, 60, 4) . inet_pton('192.0.2.10'), 1),
      'forward pointer' => self::response(0x1234, $question, "\xC0\xF0" . pack('nnNn', 1, 1, 60, 4) . inet_pton('192.0.2.10'), 1),
      'dot inside a label' => self::response(0x1234, "\x0dagent.example\x00" . pack('nn', 1, 1), $a, 1),
    ];
    foreach ($cases as $name => $packet) {
      $this->assertNull(DnsMessage::parse($packet, 0x1234, 'agent.example', DnsMessage::TYPE_A), $name);
    }
    // An answer for another question is not an answer to this one.
    $this->assertNull(DnsMessage::parse(self::response(0x1234, $question, $a, 1), 0x1234, 'other.example', DnsMessage::TYPE_A));
    $this->assertNull(DnsMessage::parse(self::response(0x1234, $question, $a, 1), 0x1234, 'agent.example', DnsMessage::TYPE_AAAA));

    // Records for names outside the question's CNAME chain are ignored.
    $stray = "\x05other\x07example\x00" . pack('nnNn', 1, 1, 60, 4) . inet_pton('10.0.0.1');
    $parsed = DnsMessage::parse(self::response(0x1234, $question, $stray . $a, 2), 0x1234, 'agent.example', DnsMessage::TYPE_A);
    $this->assertSame(['192.0.2.10'], $parsed['addresses'] ?? NULL);
    $truncated = DnsMessage::parse(self::response(0x1234, $question, '', 0, 0x8380), 0x1234, 'agent.example', DnsMessage::TYPE_A);
    $this->assertTrue($truncated['truncated'] ?? NULL);
    $missing = DnsMessage::parse(self::response(0x1234, $question, '', 0, 0x8183), 0x1234, 'agent.example', DnsMessage::TYPE_A);
    $this->assertSame(DnsMessage::RCODE_NXDOMAIN, $missing['rcode'] ?? NULL);
  }

  /**
   * Lookups against a real server on 127.0.0.1.
   */
  public function testLookups(): void {
    $port = $this->startServer('dns-server.php');
    $resolver = new BoundedDnsResolver([['127.0.0.1', $port]]);
    $this->assertTrue($resolver->isBounded());
    $this->assertSame(['127.0.0.1', '::1'], $resolver->resolve('agent.test', 5.0));
    $this->assertSame(['127.0.0.1', '::1'], $resolver->resolve('alias.test', 5.0), 'CNAME chains are followed.');
    $this->assertSame(['127.0.0.1'], $resolver->resolve('big.test', 5.0), 'A truncated answer is asked again over TCP.');
    $this->assertSame(['127.0.0.1'], $resolver->resolve('spoofed.test', 5.0), 'An answer with another ID is ignored.');
    $this->assertSame(['10.0.0.7'], $resolver->resolve('private.test', 5.0), 'The resolver reports; the fetcher decides.');
    $this->assertSame([], $resolver->resolve('missing.test', 5.0));

    // A server that never answers costs the deadline and no more. Generous
    // margins, because this measures wall-clock time on a shared machine.
    $started = microtime(TRUE);
    $this->assertSame([], $resolver->resolve('silent.test', 0.3));
    $this->assertLessThan(1.5, microtime(TRUE) - $started);

    // A resolver that does not answer leaves time for the next one.
    $resolver = new BoundedDnsResolver([['127.0.0.1', 9], ['127.0.0.1', $port]]);
    $this->assertSame(['127.0.0.1', '::1'], $resolver->resolve('agent.test', 6.0));
  }

  /**
   * Where the nameservers come from.
   */
  public function testConfiguration(): void {
    $this->assertSame([['192.0.2.53', 53], ['192.0.2.54', 5353], ['2001:db8::53', 53]], BoundedDnsResolver::parseServers([
      '192.0.2.53',
      '192.0.2.54:5353',
      '[2001:db8::53]:53',
      'resolver.example',
      '192.0.2.55:99999',
    ]));
    $file = tempnam(sys_get_temp_dir(), 'wba');
    $this->assertIsString($file);
    file_put_contents($file, "# comment\nsearch example.test\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver ::1\n");
    $this->assertSame([['192.0.2.53', 53], ['::1', 53]], BoundedDnsResolver::systemNameservers($file));
    $this->assertInstanceOf(BoundedDnsResolver::class, BoundedDnsResolver::fromSettings(new Settings([]), $file));
    $this->assertInstanceOf(BoundedDnsResolver::class, BoundedDnsResolver::fromSettings(new Settings(['web_bot_auth_resolvers' => ['192.0.2.53']]), '/nonexistent'));
    // With no nameserver anywhere, the C library resolver is the fallback,
    // and it says it is unbounded so the status report can warn.
    $fallback = BoundedDnsResolver::fromSettings(new Settings([]), '/nonexistent');
    $this->assertInstanceOf(SystemHostResolver::class, $fallback);
    $this->assertFalse($fallback->isBounded());
    unlink($file);
  }

}
