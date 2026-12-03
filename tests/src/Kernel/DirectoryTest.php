<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Kernel;

use Drupal\Core\Flood\MemoryBackend;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Site\Settings;
use Drupal\Tests\web_bot_auth\RfcVectors;
use Drupal\web_bot_auth\Directory\DirectoryException;
use Drupal\web_bot_auth\Directory\DirectoryFetcher;
use Drupal\web_bot_auth\Directory\DirectoryProofVerifier;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\FetchBudget;
use Drupal\web_bot_auth\Directory\KeyDirectory;
use Drupal\web_bot_auth\Directory\KeyDirectoryRepository;
use Drupal\web_bot_auth\Entity\KnownAgent;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth_test\FakeDirectoryServer;
use Drupal\web_bot_auth_test\FrozenTime;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

// cspell:ignore vjcm
/**
 * Tests the guarded directory fetch and the caching repository.
 */
#[Group('web_bot_auth')]
#[CoversClass(DirectoryFetcher::class)]
#[CoversClass(KeyDirectoryRepository::class)]
#[CoversClass(DirectoryProofVerifier::class)]
#[CoversClass(KeyDirectory::class)]
#[RunTestsInSeparateProcesses]
final class DirectoryTest extends WebBotAuthKernelTestBase {

  /**
   * The directory URL.
   */
  private const URL = 'https://agent.example/.well-known/http-message-signatures-directory';

  /**
   * Fetches through the repository as a request would.
   */
  private function get(string $url = self::URL, bool $keyMissing = FALSE): KeyDirectory {
    return \Drupal::getContainer()->get(KeyDirectoryRepository::class)->get(DiscoveryTarget::fromMemberValue($url), new FetchBudget('198.51.100.20'), $keyMissing);
  }

  /**
   * Returns the reason a fetch fails with.
   *
   * @phpstan-impure
   */
  private function failure(string $url = self::URL): Reason {
    try {
      $this->get($url);
    }
    catch (DirectoryException $e) {
      return $e->reason;
    }
    $this->fail('The fetch should have failed.');
  }

  /**
   * The draft E.2.3 signed directory, and its proof.
   */
  public function testSignedDirectory(): void {
    $this->serve('https://signature-agent.test/.well-known/http-message-signatures-directory', RfcVectors::DIRECTORY_BODY, RfcVectors::DIRECTORY_HEADERS + ['Cache-Control' => 'max-age=7200']);
    $directory = $this->get('https://signature-agent.test');
    $thumbprint = 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U';
    $this->assertTrue($directory->wellKnown);
    $this->assertNotNull($directory->key($thumbprint));
    $this->assertTrue($directory->hasValidProof($thumbprint, FrozenTime::$now));
    $this->assertSame(FrozenTime::$now + 7200, $directory->freshUntil);

    // The proof fails once the body no longer matches its Content-Digest.
    \Drupal::getContainer()->get(KeyDirectoryRepository::class)->clear();
    $this->serve('https://signature-agent.test/.well-known/http-message-signatures-directory', RfcVectors::DIRECTORY_BODY . ' ', RfcVectors::DIRECTORY_HEADERS);
    $this->assertFalse($this->get('https://signature-agent.test')->hasValidProof($thumbprint, FrozenTime::$now));

    // A proof dated in the future is rejected (draft appendix B.1).
    \Drupal::getContainer()->get(KeyDirectoryRepository::class)->clear();
    FrozenTime::$now = 1735689600 - 3600;
    $this->serve('https://signature-agent.test/.well-known/http-message-signatures-directory', RfcVectors::DIRECTORY_BODY, RfcVectors::DIRECTORY_HEADERS);
    $this->assertFalse($this->get('https://signature-agent.test')->hasValidProof($thumbprint, FrozenTime::$now));
  }

  /**
   * Responses that are not usable directories.
   */
  public function testRefusedResponses(): void {
    $this->configure(['discovery' => ['client_fetch_limit' => 100] + $this->config('web_bot_auth.settings')->get('discovery')]);
    $key = $this->generateAgentKey();
    $jwks = $this->jwks([$key['jwk']]);
    $cases = [
      'redirect' => [302, ['Location' => 'http://127.0.0.1/'], $jwks, Reason::Redirect],
      'not found' => [404, [], '', Reason::HttpStatus],
      'wrong media type at the well-known URI' => [
        200,
        ['Content-Type' => 'application/json'],
        $jwks,
        Reason::BadContentType,
      ],
      'content coding' => [200, ['Content-Encoding' => 'gzip'], $jwks, Reason::BadContentEncoding],
      'announced too large' => [200, ['Content-Length' => '9999999'], $jwks, Reason::TooLarge],
      'too large without Content-Length' => [200, [], '{"keys":[' . str_repeat(' ', 70000) . ']}', Reason::TooLarge],
      'not JSON' => [200, [], '<html>', Reason::MalformedDirectory],
      'no keys member' => [200, [], '{"key":[]}', Reason::MalformedDirectory],
      'keys not a list' => [200, [], '{"keys":{"a":1}}', Reason::MalformedDirectory],
      'too many keys' => [200, [], $this->jwks(array_fill(0, 33, $key['jwk'])), Reason::TooManyKeys],
    ];
    foreach ($cases as $name => [$status, $headers, $body, $reason]) {
      \Drupal::getContainer()->get(KeyDirectoryRepository::class)->clear();
      $this->serve(self::URL, $body, $headers, $status);
      $this->assertSame($reason, $this->failure(), $name);
    }
    // Redirects are never followed: one request per attempt.
    $this->assertCount(count($cases), $this->fetches());
  }

  /**
   * Malformed entries are skipped; the rest of the directory is used.
   */
  public function testMalformedEntriesSkipped(): void {
    $good = $this->generateAgentKey();
    $mislabelled = $this->generateAgentKey();
    $this->serve(self::URL, $this->jwks([
      $good['jwk'],
      $good['jwk'],
      ['kty' => 'oct', 'k' => 'c2VjcmV0'],
      ['kid' => 'not-the-thumbprint'] + $mislabelled['jwk'],
      'not an object',
    ]));
    $directory = $this->get();
    $this->assertSame([$good['thumbprint']], array_keys($directory->keys));
    $this->assertCount(3, $directory->notes);

    // Outside the well-known URI a kid is the operator's own label.
    $this->serve('https://agent.example/jwks.json', $this->jwks([['kid' => 'k1'] + $mislabelled['jwk']]), ['Content-Type' => 'application/jwk-set+json']);
    $this->assertNotNull($this->get('https://agent.example/jwks.json')->key($mislabelled['thumbprint']));
  }

  /**
   * Addresses the SSRF policy refuses, before any connection.
   */
  public function testBlockedAddresses(): void {
    $this->setSetting('web_bot_auth_allowed_ip_ranges', []);
    $this->resolveTo('agent.example', ['192.0.2.10']);
    $this->assertSame(Reason::BlockedAddress, $this->failure());
    $this->resolveTo('internal.example', ['10.0.0.7']);
    $this->assertSame(Reason::BlockedAddress, $this->failure('https://internal.example'));
    $this->resolveTo('rebind.example', ['8.8.8.8', '127.0.0.1']);
    $this->assertSame(Reason::BlockedAddress, $this->failure('https://rebind.example'));
    $this->assertSame(Reason::BlockedAddress, $this->failure('https://127.0.0.1/jwks'));
    $this->assertSame(Reason::BlockedAddress, $this->failure('https://[::1]/jwks'));
    $this->assertSame(Reason::BlockedAddress, $this->failure('https://[::ffff:169.254.169.254]/jwks'));
    $this->resolveTo('nowhere.example', []);
    $this->assertSame(Reason::DnsFailure, $this->failure('https://nowhere.example'));
    $this->assertSame([], $this->fetches(), 'No connection was attempted.');
  }

  /**
   * Caching, refresh, stale use and negative caching.
   */
  public function testCaching(): void {
    // Kept through outages as a known agent's directory (see below).
    KnownAgent::create(['id' => 'agent', 'label' => 'Agent', 'identifier' => 'https://agent.example'])->save();
    $key = $this->generateAgentKey();
    $this->serve(self::URL, $this->jwks([$key['jwk']]), ['Cache-Control' => 'max-age=600']);
    $this->get();
    $this->get();
    $this->assertCount(1, $this->fetches(), 'Served from cache.');

    // Once stale, a failed refresh keeps the old keys (draft section 6.10).
    FrozenTime::$now += 601;
    $this->serve(self::URL, '', [], 503);
    $this->assertNotNull($this->get()->key($key['thumbprint']));
    $this->assertCount(2, $this->fetches());
    // The failure is not retried at once (appendix C.5).
    $this->get();
    $this->assertCount(2, $this->fetches());

    // After the negative cache expires, a successful refresh replaces the
    // directory, and a removed key stops verifying.
    FrozenTime::$now += 301;
    $replacement = $this->generateAgentKey();
    $this->serve(self::URL, $this->jwks([$replacement['jwk']]), ['Cache-Control' => 'max-age=600']);
    $directory = $this->get();
    $this->assertNull($directory->key($key['thumbprint']));
    $this->assertNotNull($directory->key($replacement['thumbprint']));
    $this->assertCount(3, $this->fetches());

    // Past the stale window, a failure is final.
    FrozenTime::$now += 600 + 86400 + 1;
    $this->serve(self::URL, '', [], 500);
    $this->assertSame(Reason::HttpStatus, $this->failure());
  }

  /**
   * Only known agents' directories outlive their freshness.
   *
   * Anyone can name directories of their own making, as many as the fetch
   * limits allow; kept for the stale period too, they would fill the cache
   * for two days at a time.
   */
  public function testOnlyKnownDirectoriesKeptStale(): void {
    KnownAgent::create(['id' => 'agent', 'label' => 'Agent', 'identifier' => 'https://agent.example'])->save();
    $key = $this->generateAgentKey();
    $unknown = 'https://stranger.example/.well-known/http-message-signatures-directory';
    $query = self::URL . '?v=2';
    foreach ([self::URL, $unknown, $query] as $url) {
      $this->serve($url, $this->jwks([$key['jwk']]), ['Cache-Control' => 'max-age=600']);
      $this->get($url);
    }
    $cache = \Drupal::getContainer()->get('cache.web_bot_auth');
    $expire = function (string $url) use ($cache): int {
      $item = $cache->get('directory:' . hash('sha256', $url));
      $this->assertIsObject($item);
      return (int) $item->expire;
    };
    $this->assertSame(FrozenTime::$now + 600, $expire($unknown));
    $this->assertSame(FrozenTime::$now + 600, $expire($query), 'A known URL with a query added is anyone\'s.');
    $this->assertSame(FrozenTime::$now + 600 + 86400, $expire(self::URL));

    FrozenTime::$now += 601;
    foreach ([self::URL, $unknown, $query] as $url) {
      $this->serve($url, '', [], 503);
    }
    $this->assertNotNull($this->get()->key($key['thumbprint']), 'The known agent keeps its keys through the outage.');
    $this->assertSame(Reason::HttpStatus, $this->failure($unknown));
    $this->assertSame(Reason::HttpStatus, $this->failure($query));
  }

  /**
   * A failing directory with nothing cached is backed off.
   */
  public function testNegativeCache(): void {
    $this->configure(['discovery' => ['negative_ttl' => 60] + $this->config('web_bot_auth.settings')->get('discovery')]);
    // Retry-After lengthens the wait beyond the configured minimum.
    $this->serve(self::URL, '', ['Retry-After' => '120'], 503);
    $this->assertSame(Reason::HttpStatus, $this->failure());
    $this->assertSame(Reason::DiscoveryBackoff, $this->failure());
    FrozenTime::$now += 61;
    $this->assertSame(Reason::DiscoveryBackoff, $this->failure());
    $this->assertCount(1, $this->fetches());
    FrozenTime::$now += 60;
    $this->assertSame(Reason::HttpStatus, $this->failure());
    $this->assertCount(2, $this->fetches());
    // But never beyond five minutes, whatever the server asks.
    $this->serve(self::URL, '', ['Retry-After' => '86400'], 503);
    FrozenTime::$now += 121;
    $this->assertSame(Reason::HttpStatus, $this->failure());
    FrozenTime::$now += 301;
    $this->assertSame(Reason::HttpStatus, $this->failure());
    $this->assertCount(4, $this->fetches());
  }

  /**
   * Fetches are limited per client address and site-wide.
   */
  public function testFetchLimits(): void {
    $this->configure([
      'discovery' => ['client_fetch_limit' => 2, 'global_fetch_limit' => 3] + $this->config('web_bot_auth.settings')->get('discovery'),
    ]);
    $repository = \Drupal::getContainer()->get(KeyDirectoryRepository::class);
    $attempt = static function (string $host, string $client, bool $known = FALSE) use ($repository): ?Reason {
      try {
        $repository->get(DiscoveryTarget::fromMemberValue('https://' . $host), new FetchBudget($client), FALSE, $known);
      }
      catch (DirectoryException $e) {
        return $e->reason;
      }
      return NULL;
    };
    // Every host 404s, so each attempt is a real fetch.
    $this->assertSame(Reason::HttpStatus, $attempt('a.example', '198.51.100.1'));
    $this->assertSame(Reason::HttpStatus, $attempt('b.example', '198.51.100.1'));
    $this->assertSame(Reason::FetchRateLimited, $attempt('c.example', '198.51.100.1'));
    $this->assertSame(Reason::HttpStatus, $attempt('d.example', '198.51.100.2'));
    $this->assertSame(Reason::FetchRateLimited, $attempt('e.example', '198.51.100.3'), 'The site-wide limit applies too.');
    $this->assertCount(3, $this->fetches());
    // Known agents have counters of their own, so made-up directories
    // cannot use up the fetches a known agent's first visit needs.
    $this->assertSame(Reason::HttpStatus, $attempt('known.example', '198.51.100.3', TRUE));
    $this->assertSame(Reason::DiscoveryBackoff, $attempt('known.example', '198.51.100.3', TRUE));
    $this->assertCount(4, $this->fetches());
    // The flood store never receives raw addresses. Kernel tests use the
    // in-memory flood backend, read here through reflection.
    $flood = \Drupal::getContainer()->get('flood');
    $inner = (new \ReflectionProperty($flood, 'inner'))->getValue($flood);
    $this->assertInstanceOf(MemoryBackend::class, $inner);
    $events = (new \ReflectionProperty($inner, 'events'))->getValue($inner);
    $identifiers = array_keys($events[KeyDirectoryRepository::FLOOD_EVENT]);
    $this->assertCount(4, $identifiers, 'Two clients, the site-wide counter and one known agent.');
    foreach ($identifiers as $identifier) {
      $this->assertStringStartsWith('wba-', (string) $identifier);
      $this->assertStringNotContainsString('198.51.100', (string) $identifier);
    }
  }

  /**
   * A known agent's own counter is for its own directory alone.
   *
   * The same URL with a query added is the same identifier (draft section
   * 5.5), so anyone could otherwise spend the agent's fetches by sending
   * queries, and keep its directory from being fetched or refreshed.
   */
  public function testKnownAgentCounter(): void {
    $key = $this->generateAgentKey();
    $this->serve(self::URL, $this->jwks([$key['jwk']]));
    $repository = \Drupal::getContainer()->get(KeyDirectoryRepository::class);
    $limit = $this->config('web_bot_auth.settings')->get('discovery.client_fetch_limit');
    $this->assertSame(10, $limit);
    $reasons = [];
    for ($i = 0; $i <= $limit; $i++) {
      try {
        $repository->get(DiscoveryTarget::fromMemberValue(self::URL . '?' . $i), new FetchBudget('198.51.100.20'), FALSE, TRUE);
      }
      catch (DirectoryException $e) {
        $reasons[] = $e->reason;
      }
    }
    // They were the sender's own fetches, and the sender ran out of them.
    $this->assertSame([...array_fill(0, $limit, Reason::HttpStatus), Reason::FetchRateLimited], $reasons);
    $this->assertCount($limit, $this->fetches());
    // The agent's directory is fetched as if none of that had happened.
    $directory = $repository->get(DiscoveryTarget::fromMemberValue(self::URL), new FetchBudget('203.0.113.9'), FALSE, TRUE);
    $this->assertNotNull($directory->key($key['thumbprint']));
    $this->assertCount($limit + 1, $this->fetches());
  }

  /**
   * An IPv6 client's whole /64 shares one per-client counter.
   */
  public function testClientNetworks(): void {
    $this->configure([
      'discovery' => ['client_fetch_limit' => 2] + $this->config('web_bot_auth.settings')->get('discovery'),
    ]);
    $repository = \Drupal::getContainer()->get(KeyDirectoryRepository::class);
    $reasons = [];
    foreach (['2001:db8:1:2::1', '2001:db8:1:2:ffff::9', '2001:db8:1:2:abcd::7', '2001:db8:1:3::1'] as $index => $client) {
      try {
        $repository->get(DiscoveryTarget::fromMemberValue('https://h' . $index . '.example'), new FetchBudget($client));
      }
      catch (DirectoryException $e) {
        $reasons[] = $e->reason;
      }
    }
    $this->assertSame([Reason::HttpStatus, Reason::HttpStatus, Reason::FetchRateLimited, Reason::HttpStatus], $reasons);
  }

  /**
   * An IPv4 client written as IPv6 is still one IPv4 client.
   *
   * Some proxies and dual-stack listeners report "::ffff:198.51.100.1". Cut
   * to a /64 like an IPv6 address, every such client would share one
   * counter, and one of them could use up the fetches of all.
   */
  public function testMappedIpv4Clients(): void {
    $this->configure([
      'discovery' => ['client_fetch_limit' => 1] + $this->config('web_bot_auth.settings')->get('discovery'),
    ]);
    $repository = \Drupal::getContainer()->get(KeyDirectoryRepository::class);
    $reasons = [];
    foreach (['::ffff:198.51.100.1', '::ffff:203.0.113.9', '198.51.100.1', '0:0:0:0:0:ffff:cb00:7109'] as $index => $client) {
      try {
        $repository->get(DiscoveryTarget::fromMemberValue('https://m' . $index . '.example'), new FetchBudget($client));
      }
      catch (DirectoryException $e) {
        $reasons[] = $e->reason;
      }
    }
    // Two clients, each fetching once, then each again in another spelling.
    $this->assertSame([Reason::HttpStatus, Reason::HttpStatus, Reason::FetchRateLimited, Reason::FetchRateLimited], $reasons);
  }

  /**
   * A request never waits for another request's fetch (appendix C.3).
   */
  public function testNoWaitOnBusyHost(): void {
    $busy = $this->createMock(LockBackendInterface::class);
    $busy->method('acquire')->willReturn(FALSE);
    // Waiting would hold this worker for up to the fetch timeout, for free.
    $busy->expects($this->never())->method('wait');
    \Drupal::getContainer()->set('lock', $busy);
    $this->assertSame(Reason::DiscoveryInProgress, $this->failure());
    $this->assertSame([], $this->fetches());
  }

  /**
   * One request makes at most one fetch; a cached copy needs none.
   */
  public function testFetchBudget(): void {
    $key = $this->generateAgentKey();
    $repository = \Drupal::getContainer()->get(KeyDirectoryRepository::class);
    $this->serve('https://a.example/.well-known/http-message-signatures-directory', $this->jwks([$key['jwk']]));
    $this->serve('https://b.example/.well-known/http-message-signatures-directory', $this->jwks([$key['jwk']]));
    $budget = new FetchBudget('198.51.100.20');
    $repository->get(DiscoveryTarget::fromMemberValue('https://a.example'), $budget);
    try {
      $repository->get(DiscoveryTarget::fromMemberValue('https://b.example'), $budget);
      $this->fail('A second fetch in one request must not happen.');
    }
    catch (DirectoryException $e) {
      $this->assertSame(Reason::FetchDeferred, $e->reason);
    }
    // Cached directories cost nothing from the budget.
    $this->assertNotNull($repository->get(DiscoveryTarget::fromMemberValue('https://a.example'), $budget)->key($key['thumbprint']));
    $this->assertCount(1, $this->fetches());
  }

  /**
   * Failures that belong to a host back off every URL on it.
   */
  public function testHostFailure(): void {
    $state = \Drupal::getContainer()->get('state');
    $state->set(FakeDirectoryServer::RESPONSES, ['https://slow.example/one' => ['error' => 'connect']]);
    $this->assertSame(Reason::ConnectionFailed, $this->failure('https://slow.example/one'));
    // Another path on the same host is not tried again for a while.
    $this->assertSame(Reason::DiscoveryBackoff, $this->failure('https://slow.example/two'));
    $this->assertCount(1, $this->fetches());
    // An HTTP error is about one URL only.
    $this->assertSame(Reason::HttpStatus, $this->failure('https://fine.example/one'));
    $this->assertSame(Reason::HttpStatus, $this->failure('https://fine.example/two'));
    $this->assertCount(3, $this->fetches());
  }

  /**
   * Operators can refresh a directory regardless of the cache.
   */
  public function testRefresh(): void {
    $key = $this->generateAgentKey();
    $this->serve(self::URL, $this->jwks([$key['jwk']]));
    $repository = \Drupal::getContainer()->get(KeyDirectoryRepository::class);
    $target = DiscoveryTarget::fromMemberValue('https://agent.example');
    $repository->refresh($target);
    $repository->refresh($target);
    $this->assertCount(2, $this->fetches());
    $this->assertNotNull($repository->cached($target));
    $repository->forget($target);
    $this->assertNull($repository->cached($target));
  }

  /**
   * The fetch connects to the checked address, by its canonical URL (H1).
   *
   * Whatever spelling of the host the request used.
   */
  public function testConnectionTarget(): void {
    $key = $this->generateAgentKey();
    $this->serve('https://agent.example/jwks.json', $this->jwks([$key['jwk']]), ['Content-Type' => 'application/jwk-set+json']);
    $this->resolveTo('agent.example', ['192.0.2.33', '192.0.2.34']);
    $this->get('https://Agent.Example.:443/jwks.json');
    $fetch = $this->fetches()[0];
    $this->assertSame('https://agent.example/jwks.json', $fetch['url']);
    $this->assertSame(['::192.0.2.33:443'], $fetch['connect_to']);
    // The lookup and the transfer share one deadline.
    $this->assertLessThanOrEqual(3.0, $fetch['timeout']);

    // Behind an outbound proxy the proxy connects, and the status report
    // says the connection cannot be tied to the checked address.
    \Drupal::getContainer()->get(KeyDirectoryRepository::class)->clear();
    $this->setSetting('http_client_config', ['proxy' => ['https' => 'http://proxy.example:3128']]);
    // Services built before the change hold the old settings object.
    $container = \Drupal::getContainer();
    $container->set('settings', Settings::getInstance());
    $container->set('web_bot_auth.directory_fetcher', NULL);
    $container->set('web_bot_auth.directories', NULL);
    $this->get('https://agent.example/jwks.json');
    $this->assertNull($this->fetches()[1]['connect_to']);
  }

  /**
   * Cron keeps known agents' directories cached ahead of their requests.
   */
  public function testWarm(): void {
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => 'https://acme.example'])->save();
    KnownAgent::create(['id' => 'beta', 'label' => 'Beta', 'identifier' => 'https://beta.example', 'trust' => 'deny'])->save();
    KnownAgent::create(['id' => 'gamma', 'label' => 'Gamma', 'identifier' => 'https://gamma.example', 'status' => FALSE])->save();
    $key = $this->generateAgentKey();
    $this->serve('https://acme.example/.well-known/http-message-signatures-directory', $this->jwks([$key['jwk']]), ['Cache-Control' => 'max-age=3600']);
    \Drupal::getContainer()->get('cron')->run();
    // Only the allowed, enabled agent is fetched.
    $this->assertSame(['https://acme.example/.well-known/http-message-signatures-directory'], array_column($this->fetches(), 'url'));
    $this->assertNotNull(\Drupal::getContainer()->get(KeyDirectoryRepository::class)->cached(DiscoveryTarget::fromMemberValue('https://acme.example')));
    // Fresh directories are left alone; ones about to expire are refreshed.
    \Drupal::getContainer()->get('cron')->run();
    $this->assertCount(1, $this->fetches());
    FrozenTime::$now += 3600 - 300;
    \Drupal::getContainer()->get('cron')->run();
    $this->assertCount(2, $this->fetches());

    // Bounded per run.
    $repository = \Drupal::getContainer()->get(KeyDirectoryRepository::class);
    $targets = [];
    foreach (['a', 'b', 'c'] as $host) {
      $targets[] = DiscoveryTarget::fromMemberValue('https://' . $host . '.example');
    }
    $this->assertSame(2, $repository->warm($targets, 2));
  }

  /**
   * Every known agent gets its turn, however many there are.
   *
   * With hourly cron and hour-long directories every agent needs warming at
   * every run, so a fixed order would refresh the same few each time and
   * never reach the others.
   */
  public function testWarmReachesEveryAgent(): void {
    $key = $this->generateAgentKey();
    $urls = [];
    foreach (range('a', 'g') as $letter) {
      KnownAgent::create([
        'id' => 'agent_' . $letter,
        'label' => 'Agent ' . $letter,
        'identifier' => 'https://' . $letter . '.example',
      ])->save();
      $url = 'https://' . $letter . '.example/.well-known/http-message-signatures-directory';
      $this->serve($url, $this->jwks([$key['jwk']]), ['Cache-Control' => 'max-age=3600']);
      $urls[] = $url;
    }
    \Drupal::getContainer()->get('cron')->run();
    FrozenTime::$now += 3600;
    \Drupal::getContainer()->get('cron')->run();
    $fetched = array_unique(array_column($this->fetches(), 'url'));
    sort($fetched);
    $this->assertSame($urls, $fetched, 'Two runs of five fetches reach all seven agents.');
  }

  /**
   * Connection failures are reported as such.
   */
  public function testConnectionFailure(): void {
    $responses = [self::URL => ['error' => 'connect']];
    \Drupal::getContainer()->get('state')->set(FakeDirectoryServer::RESPONSES, $responses);
    $this->assertSame(Reason::ConnectionFailed, $this->failure());
  }

}
