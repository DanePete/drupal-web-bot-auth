<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Kernel;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\web_bot_auth\Traits\LocalServersTrait;
use Drupal\Tests\web_bot_auth\Traits\SignsRequestsTrait;
use Drupal\web_bot_auth\Directory\BoundedDnsResolver;
use Drupal\web_bot_auth\Directory\DirectoryException;
use Drupal\web_bot_auth\Directory\DirectoryFetcher;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\FetchBudget;
use Drupal\web_bot_auth\Directory\KeyDirectory;
use Drupal\web_bot_auth\Directory\KeyDirectoryRepository;
use Drupal\web_bot_auth\Verification\Reason;
use GuzzleHttp\Client;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Fetches key directories for real: DNS, address checks, cURL and TLS.
 *
 * Every other test swaps the network for fakes, which is how a DNS
 * rebinding bypass once went unnoticed (review finding H1). Here the module
 * runs with its own resolver and HTTP client, against a DNS server and a TLS
 * server on 127.0.0.1 (allowed for the test through the settings.php escape
 * hatch). Only the trusted certificate and the port differ from production:
 * the servers cannot bind 443.
 */
#[Group('web_bot_auth')]
#[CoversClass(DirectoryFetcher::class)]
#[CoversClass(BoundedDnsResolver::class)]
#[RunTestsInSeparateProcesses]
final class RealTransportTest extends KernelTestBase {

  use LocalServersTrait;
  use SignsRequestsTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'web_bot_auth'];

  /**
   * Scratch directory for the certificate, directory and server log.
   */
  private string $scratch;

  /**
   * The certificate files.
   *
   * @var array{pem: string, certificate: string}
   */
  private array $tls;

  /**
   * The DNS server's port.
   */
  private int $dnsPort;

  /**
   * The HTTPS server's port.
   */
  private int $httpsPort;

  /**
   * The key the directory serves.
   *
   * @var array{secret: string, public: string, jwk: array<string, string>, thumbprint: string}
   */
  private array $key;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    // The servers must be up before the container that points at them.
    $this->scratch = sys_get_temp_dir() . '/wba-transport-' . bin2hex(random_bytes(6));
    mkdir($this->scratch);
    $this->tls = $this->writeCertificate('agent.test', $this->scratch);
    $this->key = $this->generateAgentKey();
    file_put_contents($this->scratch . '/jwks.json', $this->jwks([$this->key['jwk']]));
    touch($this->scratch . '/requests.log');
    $this->dnsPort = $this->startServer('dns-server.php');
    $this->httpsPort = $this->startServer('https-server.php', [
      $this->tls['pem'],
      $this->scratch . '/jwks.json',
      $this->scratch . '/requests.log',
    ]);
    parent::setUp();
    $this->installConfig(['web_bot_auth']);
    $this->setSetting('web_bot_auth_resolvers', ['127.0.0.1:' . $this->dnsPort]);
    $this->setSetting('web_bot_auth_allowed_ip_ranges', ['127.0.0.0/8', '::1/128']);
    $discovery = ['timeout' => 2.0, 'connect_timeout' => 1.0] + $this->config('web_bot_auth.settings')->get('discovery');
    $this->config('web_bot_auth.settings')->set('discovery', $discovery)->save();
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    $this->stopServers();
    foreach (glob($this->scratch . '/*') ?: [] as $file) {
      unlink($file);
    }
    rmdir($this->scratch);
    parent::tearDown();
  }

  /**
   * {@inheritdoc}
   */
  public function register(ContainerBuilder $container): void {
    parent::register($container);
    // The production client, trusting the test certificate.
    $container->register('web_bot_auth.http_client', Client::class)
      ->addArgument([
        'verify' => $this->tls['certificate'],
        'allow_redirects' => FALSE,
        'http_errors' => FALSE,
        'decode_content' => FALSE,
      ]);
    $container->getDefinition('web_bot_auth.directory_fetcher')->setArgument('$port', $this->httpsPort);
  }

  /**
   * Fetches a URL with the module's own fetcher.
   */
  private function fetch(string $url): KeyDirectory {
    return \Drupal::getContainer()->get('web_bot_auth.directory_fetcher')->fetch(DiscoveryTarget::fromMemberValue($url));
  }

  /**
   * Returns why a fetch failed.
   */
  private function failure(string $url): DirectoryException {
    try {
      $this->fetch($url);
    }
    catch (DirectoryException $e) {
      return $e;
    }
    $this->fail($url . ' should not have been fetched.');
  }

  /**
   * Returns the requests the HTTPS server received.
   *
   * @return list<string>
   *   Request line and Host header of each.
   */
  private function served(): array {
    return array_values(array_filter(explode("\n", (string) file_get_contents($this->scratch . '/requests.log'))));
  }

  /**
   * Every spelling of a host connects to the checked address (finding H1).
   *
   * The request also carries the canonical name, never the spelling sent.
   */
  public function testCanonicalHostConnectsToCheckedAddress(): void {
    // The DNS server knows "agent.test" only; nothing else on this machine
    // resolves it. Had cURL looked up any spelling itself, the fetch would
    // fail with "Could not resolve host".
    foreach (['https://agent.test/jwks', 'https://agent.test./jwks', 'https://AGENT.Test.:443/jwks'] as $url) {
      $directory = $this->fetch($url);
      $this->assertNotNull($directory->key($this->key['thumbprint']), $url);
      $this->assertSame('https://agent.test/jwks', $directory->identifier);
    }
    $this->assertSame(array_fill(0, 3, 'GET /jwks HTTP/1.1 | Host: agent.test'), $this->served());
  }

  /**
   * The certificate is checked against the canonical name.
   */
  public function testCertificateChecked(): void {
    // "other.test" resolves to the same server, whose certificate is for
    // agent.test only.
    $this->assertSame(Reason::ConnectionFailed, $this->failure('https://other.test/jwks')->reason);
  }

  /**
   * Addresses are checked before any connection.
   */
  public function testBlockedAddressNeverConnected(): void {
    $this->assertSame(Reason::BlockedAddress, $this->failure('https://private.test/jwks')->reason);
    $this->assertSame(Reason::DnsFailure, $this->failure('https://missing.test/jwks')->reason);
    $this->assertSame([], $this->served());
  }

  /**
   * A nameserver that never answers costs the connect timeout, no more.
   */
  public function testDnsDeadline(): void {
    $started = microtime(TRUE);
    $failure = $this->failure('https://silent.test/jwks');
    $this->assertSame(Reason::DnsFailure, $failure->reason);
    $this->assertStringContainsString('within 1 seconds', $failure->getMessage());
    // Generous margin: wall-clock time on a shared machine.
    $this->assertLessThan(2.5, microtime(TRUE) - $started);
    $this->assertSame([], $this->served());
  }

  /**
   * Slow, oversized and redirecting directories.
   */
  public function testTransferLimits(): void {
    $this->assertSame(Reason::TooLarge, $this->failure('https://agent.test/big')->reason);
    $this->assertSame(Reason::Redirect, $this->failure('https://agent.test/redirect')->reason);
    // The redirect was not followed: nothing else was requested.
    $this->assertSame([
      'GET /big HTTP/1.1 | Host: agent.test',
      'GET /redirect HTTP/1.1 | Host: agent.test',
    ], $this->served());
    // Last, because the server answers one connection at a time.
    $slow = $this->failure('https://agent.test/slow');
    $this->assertSame(Reason::ConnectionFailed, $slow->reason);
    $this->assertMatchesRegularExpression('/timed out|cURL error 28/i', $slow->getMessage());
  }

  /**
   * A URL that answers too slowly says nothing about its host's other URLs.
   *
   * Otherwise naming one slow page on an agent's host would keep that
   * agent's directory from being fetched for the next five minutes, and
   * anyone could do it again as often as they liked.
   */
  public function testSlowUrlDoesNotBackOffItsHost(): void {
    $this->assertSame(Reason::ConnectionFailed, $this->get('https://agent.test/slow'));
    // The server answers one connection at a time: wait, on the condition
    // and bounded, until it is done with the slow one.
    $deadline = microtime(TRUE) + 15;
    do {
      try {
        $this->fetch('https://agent.test/jwks');
        $free = TRUE;
      }
      catch (DirectoryException) {
        $free = FALSE;
      }
    } while (!$free && microtime(TRUE) < $deadline);
    $this->assertTrue($free, 'The test server did not come back.');

    // The slow URL is not tried again for a while; the directory beside it
    // is fetched as usual.
    $this->assertSame(Reason::DiscoveryBackoff, $this->get('https://agent.test/slow'));
    $directory = $this->get('https://agent.test/jwks');
    $this->assertInstanceOf(KeyDirectory::class, $directory);
    $this->assertNotNull($directory->key($this->key['thumbprint']));

    // A host that cannot be reached at all (here: its certificate is for
    // another name) is still backed off as a whole, without a second try.
    $this->assertSame(Reason::ConnectionFailed, $this->get('https://other.test/one'));
    $served = count($this->served());
    $this->assertSame(Reason::DiscoveryBackoff, $this->get('https://other.test/two'));
    $this->assertCount($served, $this->served());
  }

  /**
   * Gets a directory through the repository, as a request would.
   *
   * @phpstan-impure
   *
   * @return \Drupal\web_bot_auth\Directory\KeyDirectory|\Drupal\web_bot_auth\Verification\Reason
   *   The directory, or why it could not be had.
   */
  private function get(string $url): KeyDirectory|Reason {
    try {
      return \Drupal::getContainer()->get(KeyDirectoryRepository::class)->get(DiscoveryTarget::fromMemberValue($url), new FetchBudget('198.51.100.20'));
    }
    catch (DirectoryException $e) {
      return $e->reason;
    }
  }

}
