<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Functional;

// cspell:ignore Anfrage anerkannt nicht Signatur wurde
use Drupal\web_bot_auth\Entity\KnownAgent;
use Drupal\web_bot_auth\EventSubscriber\TerminateSubscriber;
use Drupal\web_bot_auth\StackMiddleware\WebBotAuthMiddleware;
use Drupal\web_bot_auth_test\FakeDirectoryServer;
use GuzzleHttp\Client;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Signed requests over real HTTP: middleware, policy, page cache, report.
 */
#[Group('web_bot_auth')]
#[CoversClass(WebBotAuthMiddleware::class)]
#[CoversClass(TerminateSubscriber::class)]
#[RunTestsInSeparateProcesses]
final class SignedRequestTest extends WebBotAuthBrowserTestBase {

  /**
   * The agent's identifier.
   */
  private const AGENT = 'https://agent.example/.well-known/http-message-signatures-directory';

  /**
   * Verified agents are recognized; nobody else is.
   */
  public function testVerification(): void {
    $unsigned = $this->fetch('/web-bot-auth-test/agent');
    $this->assertSame(200, $unsigned->getStatusCode());
    $this->assertStringContainsString('Verified agents: none', (string) $unsigned->getBody());
    $this->assertSame(403, $this->fetch('/web-bot-auth-test/agents-only')->getStatusCode());

    $signed = $this->fetch('/web-bot-auth-test/agent', $this->signedFor('/web-bot-auth-test/agent'));
    $this->assertStringContainsString('Verified agents: ' . self::AGENT, (string) $signed->getBody());
    $this->assertSame(200, $this->fetch('/web-bot-auth-test/agents-only', $this->signedFor('/web-bot-auth-test/agents-only'))->getStatusCode());
    // "TRUE" admits known agents only: anyone can publish a directory.
    $this->assertSame(403, $this->fetch('/web-bot-auth-test/known-agents-only', $this->signedFor('/web-bot-auth-test/known-agents-only'))->getStatusCode());
    KnownAgent::create(['id' => 'agent', 'label' => 'Example agent', 'identifier' => 'https://agent.example'])->save();
    $this->assertSame(200, $this->fetch('/web-bot-auth-test/known-agents-only', $this->signedFor('/web-bot-auth-test/known-agents-only'))->getStatusCode());

    // A signature made for another host does not verify here.
    $elsewhere = $this->signedFor('/web-bot-auth-test/agent', ['authority' => 'other.example']);
    $this->assertSame(403, $this->fetch('/web-bot-auth-test/agents-only', $elsewhere)->getStatusCode());

    // The directory was fetched once, connecting to the checked address.
    $fetches = FakeDirectoryServer::requests($this->container->get('state'));
    $this->assertCount(1, $fetches);
    $this->assertSame(['::192.0.2.10:443'], $fetches[0]['connect_to']);
  }

  /**
   * A signed Content-Digest of no body does not vouch for a form upload.
   *
   * The web server's PHP reads a multipart/form-data POST into $_POST and
   * leaves the raw content empty, so the digest of "" matched before.
   */
  public function testContentDigestAndMultipartBody(): void {
    $path = '/web-bot-auth-test/peer';
    $headers = $this->signedFor($path, [
      'method' => 'POST',
      'components' => ['"@method"', '"@authority"', '"content-digest"', '"signature-agent";key="sig1"'],
      'headers' => ['Content-Digest' => 'sha-256=:' . base64_encode(hash('sha256', '', TRUE)) . ':'],
    ]);
    $headers['Cookie'] = 'SIMPLETEST_USER_AGENT=' . rawurlencode((string) drupal_generate_test_ua($this->databasePrefix));
    $client = new Client(['http_errors' => FALSE, 'allow_redirects' => FALSE, 'cookies' => FALSE]);
    $post = fn (array $options): array => json_decode((string) $client->request('POST', $this->buildUrl($path), ['headers' => $headers] + $options)->getBody(), TRUE);

    // The body it was signed for verifies.
    $this->assertSame([self::AGENT], $post([])['verified']);
    // Form fields sent under the same signature do not.
    $result = $post(['multipart' => [['name' => 'order', 'contents' => '2']]]);
    $this->assertSame([], $result['verified']);
    $this->assertSame('content_digest_mismatch', $result['reason']);
  }

  /**
   * Behind a proxy or CDN, Drupal's reverse proxy settings decide the host.
   *
   * They decide the scheme too, which signatures may cover as well.
   */
  public function testBehindReverseProxy(): void {
    // The test client stands in for the proxy: it connects over plain HTTP
    // to the origin and forwards the scheme and host the agent used.
    $this->config('web_bot_auth.settings')->set('allow_insecure_transport', FALSE)->save();
    $peer = $this->peer('/web-bot-auth-test/peer');
    $this->assertIsString($peer['remote_address']);
    $forwarded = [
      'X-Forwarded-Proto' => 'https',
      'X-Forwarded-Host' => 'www.example.test',
      'X-Forwarded-Port' => '443',
    ];
    $signed = $this->signedHeaders($this->agentKey, 'https://agent.example', [
      'authority' => 'www.example.test',
      'components' => ['"@authority"', '"@scheme"', '"signature-agent";key="sig1"'],
    ]);

    // Without the settings, Drupal does not trust the forwarded host and the
    // signature is not accepted. (Some web servers, ddev's nginx among them,
    // map X-Forwarded-Proto to HTTPS themselves, so the scheme may already
    // read https here; the host never does.)
    $untrusted = $this->peer('/web-bot-auth-test/peer', $forwarded + $signed);
    $this->assertNotSame('www.example.test', $untrusted['host']);
    $this->assertContains($untrusted['reason'], ['insecure_transport', 'bad_signature']);
    $this->assertSame([], $untrusted['verified']);

    $this->writeSettings([
      'settings' => [
        'reverse_proxy' => (object) ['value' => TRUE, 'required' => TRUE],
        'reverse_proxy_addresses' => (object) ['value' => [$peer['remote_address']], 'required' => TRUE],
      ],
    ]);
    $trusted = $this->peer('/web-bot-auth-test/peer', $forwarded + $signed);
    $this->assertSame('https', $trusted['scheme']);
    $this->assertSame('www.example.test', $trusted['host']);
    $this->assertSame([self::AGENT], $trusted['verified'], $trusted['reason']);

    // A proxy that replaces the host without forwarding the original one
    // breaks @authority, which is the point of covering it.
    $hostReplaced = $this->peer('/web-bot-auth-test/peer', ['X-Forwarded-Proto' => 'https'] + $signed);
    $this->assertSame('bad_signature', $hostReplaced['reason']);
  }

  /**
   * Requests the peer page and decodes what Drupal saw.
   *
   * @param string $path
   *   The path.
   * @param array<string, string> $headers
   *   The request headers.
   *
   * @return array{remote_address: mixed, scheme: string, host: string, reason: string, verified: list<string>}
   *   The decoded page.
   */
  private function peer(string $path, array $headers = []): array {
    $response = $this->fetch($path, $headers);
    $this->assertSame(200, $response->getStatusCode());
    $data = json_decode((string) $response->getBody(), TRUE, 8, JSON_THROW_ON_ERROR);
    $this->assertIsArray($data);
    /** @var array{remote_address: mixed, scheme: string, host: string, reason: string, verified: list<string>} $data */
    return $data;
  }

  /**
   * Agent-specific pages never reach the page cache or a shared cache.
   */
  public function testPageCacheSafety(): void {
    // As on a site behind a CDN or reverse proxy cache.
    $this->config('system.performance')->set('cache.page.max_age', 3600)->save();

    // An ordinary page is cached for everyone, agents included.
    $this->assertSame('MISS', $this->fetch('/web-bot-auth-test/plain')->getHeaderLine('X-Drupal-Cache'));
    $hit = $this->fetch('/web-bot-auth-test/plain');
    $this->assertSame('HIT', $hit->getHeaderLine('X-Drupal-Cache'));
    $this->assertStringContainsString('public', $hit->getHeaderLine('Cache-Control'));

    // A page varying by agent is never stored, so neither variant can be
    // served to the other audience.
    $uncacheable = 'UNCACHEABLE (response policy)';
    $this->assertSame($uncacheable, $this->fetch('/web-bot-auth-test/agent')->getHeaderLine('X-Drupal-Cache'));
    $unsigned = $this->fetch('/web-bot-auth-test/agent');
    $this->assertSame($uncacheable, $unsigned->getHeaderLine('X-Drupal-Cache'));
    // Shared caches in front of Drupal are told not to store it either.
    $this->assertStringContainsString('private', $unsigned->getHeaderLine('Cache-Control'));
    $signed = $this->fetch('/web-bot-auth-test/agent', $this->signedFor('/web-bot-auth-test/agent'));
    $this->assertStringContainsString(self::AGENT, (string) $signed->getBody());
    $this->assertSame($uncacheable, $signed->getHeaderLine('X-Drupal-Cache'));
    $this->assertStringContainsString('private', $signed->getHeaderLine('Cache-Control'));
    $after = $this->fetch('/web-bot-auth-test/agent');
    $this->assertStringContainsString('Verified agents: none', (string) $after->getBody());

    // A verified request's response is not stored either: the next
    // ordinary request is the first to be stored.
    $verified = $this->fetch('/web-bot-auth-test/plain?fresh=1', $this->signedFor('/web-bot-auth-test/plain?fresh=1'));
    $this->assertSame($uncacheable, $verified->getHeaderLine('X-Drupal-Cache'));
    $this->assertStringContainsString('private', $verified->getHeaderLine('Cache-Control'));
    $this->assertSame('MISS', $this->fetch('/web-bot-auth-test/plain?fresh=1')->getHeaderLine('X-Drupal-Cache'));
    $this->assertSame('HIT', $this->fetch('/web-bot-auth-test/plain?fresh=1')->getHeaderLine('X-Drupal-Cache'));
  }

  /**
   * Refusals happen before the page cache and are never cached.
   */
  public function testRefusals(): void {
    // Warm the page cache, then make sure refusals still apply.
    $this->fetch('/web-bot-auth-test/plain');
    $forged = $this->signedFor('/web-bot-auth-test/plain');
    $forged['Signature'] = 'sig1=:' . base64_encode(str_repeat("\x01", 64)) . ':';
    $this->assertSame(200, $this->fetch('/web-bot-auth-test/plain', $forged)->getStatusCode(), 'Invalid signatures are only recorded by default.');

    $this->config('web_bot_auth.settings')->set('policy.invalid', 'block')->save();
    $refused = $this->fetch('/web-bot-auth-test/plain', $forged);
    $this->assertSame(403, $refused->getStatusCode());
    $this->assertStringContainsString('no-store', $refused->getHeaderLine('Cache-Control'));
    $this->assertStringContainsString('tag="web-bot-auth"', $refused->getHeaderLine('Accept-Signature'));
    $this->assertSame('', $refused->getHeaderLine('X-Drupal-Cache'));
    $this->assertSame(400, $this->fetch('/web-bot-auth-test/plain', [
      'Signature-Input' => 'sig1=(',
      'Signature' => 'sig1=:AAAA:',
      'Signature-Agent' => 'sig1="https://agent.example"',
    ])->getStatusCode());
    // Unreadable fields with nothing of Web Bot Auth about them belong to
    // some other application, and are left alone (finding L8).
    $this->assertSame(200, $this->fetch('/web-bot-auth-test/plain', [
      'Signature-Input' => 'sig1=(',
      'Signature' => 'sig1=:AAAA:',
    ])->getStatusCode());

    KnownAgent::create([
      'id' => 'denied',
      'label' => 'Denied',
      'identifier' => 'https://denied.example',
      'trust' => 'deny',
    ])->save();
    $this->serveDirectory('https://denied.example/.well-known/http-message-signatures-directory', $this->jwks([$this->agentKey['jwk']]));
    $denied = $this->signedFor('/web-bot-auth-test/plain', ['agent' => 'https://denied.example', 'label' => 'd']);
    $this->assertSame(403, $this->fetch('/web-bot-auth-test/plain', $denied)->getStatusCode());
    // Adding a verified signature of one's own does not unlock a denied
    // identity (finding L1).
    $other = $this->signedFor('/web-bot-auth-test/plain', ['label' => 'a']);
    $both = [
      'Signature-Agent' => $denied['Signature-Agent'] . ', ' . $other['Signature-Agent'],
      'Signature-Input' => $denied['Signature-Input'] . ', ' . $other['Signature-Input'],
      'Signature' => $denied['Signature'] . ', ' . $other['Signature'],
    ];
    $this->assertSame(403, $this->fetch('/web-bot-auth-test/plain', $both)->getStatusCode());
  }

  /**
   * Refusals stay refusals on a site whose default language is not English.
   *
   * The middleware runs before Drupal puts the request on the request stack,
   * and Interface Translation needs the current request the first time it
   * meets a string.
   */
  public function testRefusalsOnTranslatedSite(): void {
    $this->container->get('module_installer')->install(['language', 'locale']);
    $this->rebuildContainer();
    $this->container->get('entity_type.manager')->getStorage('configurable_language')->create([
      'id' => 'de',
      'label' => 'German',
    ])->save();
    $this->config('system.site')->set('default_langcode', 'de')->save();
    $this->config('web_bot_auth.settings')->set('policy.invalid', 'block')->save();
    $this->rebuildContainer();

    $forged = $this->signedFor('/web-bot-auth-test/plain');
    $forged['Signature'] = 'sig1=:' . base64_encode(str_repeat("\x01", 64)) . ':';
    $refused = $this->fetch('/web-bot-auth-test/plain', $forged);
    $this->assertSame(403, $refused->getStatusCode(), substr((string) $refused->getBody(), 0, 300));
    $this->assertStringContainsString('The request signature could not be verified.', (string) $refused->getBody());
    $this->assertStringContainsString('tag="web-bot-auth"', $refused->getHeaderLine('Accept-Signature'));

    // The message is now known to Interface Translation, and translating it
    // there changes what the next refusal says.
    $storage = $this->container->get('locale.storage');
    $source = $storage->findString(['source' => 'The request signature could not be verified.']);
    $this->assertNotNull($source);
    $storage->createTranslation([
      'lid' => $source->getId(),
      'language' => 'de',
      'translation' => 'Die Signatur der Anfrage wurde nicht anerkannt.',
    ])->save();
    $this->container->get('cache_tags.invalidator')->invalidateTags(['locale']);
    $translated = $this->fetch('/web-bot-auth-test/plain', $forged);
    $this->assertSame(403, $translated->getStatusCode());
    $this->assertStringContainsString('Die Signatur der Anfrage wurde nicht anerkannt.', (string) $translated->getBody());
  }

  /**
   * Requests borrowing a known agent's User-Agent, configured through the UI.
   */
  public function testImpostors(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer web bot auth']));
    $this->drupalGet('/admin/config/services/web-bot-auth/agents/add');
    $this->submitForm([
      'label' => 'Agent',
      'id' => 'agent',
      'identifier' => 'https://agent.example',
      'user_agent_patterns' => 'ExampleAgent/',
    ], 'Save');
    $this->assertSession()->pageTextContains('Added known agent Agent.');
    $this->drupalGet('/admin/config/services/web-bot-auth');
    $this->submitForm(['unsigned_claims' => 'block'], 'Save configuration');
    // The check is compiled into the container, which the saves rebuilt.
    $this->assertStringContainsString('Claims action: block; match: agent', (string) $this->fetch('/web-bot-auth-test/claims')->getBody());

    $impostor = $this->fetch('/web-bot-auth-test/plain', ['User-Agent' => 'Mozilla/5.0 (compatible; ExampleAgent/1.0)']);
    $this->assertSame(403, $impostor->getStatusCode());
    $this->assertStringContainsString('reserved for an agent that signs its requests', (string) $impostor->getBody());
    $genuine = $this->signedFor('/web-bot-auth-test/plain') + ['User-Agent' => 'Mozilla/5.0 (compatible; ExampleAgent/1.0)'];
    $this->assertSame(200, $this->fetch('/web-bot-auth-test/plain', $genuine)->getStatusCode());
    $this->assertSame(200, $this->fetch('/web-bot-auth-test/plain', ['User-Agent' => 'Mozilla/5.0'])->getStatusCode());

    // Turning the check off again takes effect on the next request.
    $this->drupalGet('/admin/config/services/web-bot-auth');
    $this->submitForm(['unsigned_claims' => 'off'], 'Save configuration');
    $this->assertSame(200, $this->fetch('/web-bot-auth-test/plain', ['User-Agent' => 'Mozilla/5.0 (compatible; ExampleAgent/1.0)'])->getStatusCode());
  }

  /**
   * Verified agents marked exempt pass the listed flood events.
   */
  public function testFloodExemption(): void {
    KnownAgent::create([
      'id' => 'agent',
      'label' => 'Agent',
      'identifier' => 'https://agent.example',
      'exempt_flood' => TRUE,
    ])->save();
    $this->config('web_bot_auth.settings')->set('flood_exempt_events', ['web_bot_auth_test.event'])->save();
    $this->assertStringContainsString('Flood allowed', (string) $this->fetch('/web-bot-auth-test/flood')->getBody());
    $this->assertStringContainsString('Flood blocked', (string) $this->fetch('/web-bot-auth-test/flood')->getBody());
    $signed = $this->fetch('/web-bot-auth-test/flood', $this->signedFor('/web-bot-auth-test/flood'));
    $this->assertStringContainsString('Flood allowed', (string) $signed->getBody());
  }

  /**
   * Verified requests served from the page cache are counted too.
   *
   * Core skips kernel.terminate for page cache hits, so the count cannot
   * depend on it: on a typical site, bots mostly fetch cached pages.
   */
  public function testTrafficCountsPageCacheHits(): void {
    $this->config('system.performance')->set('cache.page.max_age', 3600)->save();
    $this->fetch('/web-bot-auth-test/plain');
    foreach (['one', 'two'] as $nonce) {
      $response = $this->fetch('/web-bot-auth-test/plain', $this->signedFor('/web-bot-auth-test/plain', ['nonce' => $nonce]));
      $this->assertSame('HIT', $response->getHeaderLine('X-Drupal-Cache'));
    }
    $this->waitForTraffic(2);
    $count = fn (string $outcome): int => (int) $this->container->get('database')->query('SELECT SUM([requests]) FROM {web_bot_auth_traffic} WHERE [outcome] = :outcome', [':outcome' => $outcome])?->fetchField();
    $this->assertSame(2, $count('verified'));

    // A request this module refuses never reaches the kernel either.
    $this->config('web_bot_auth.settings')->set('policy.invalid', 'block')->save();
    $forged = $this->signedFor('/web-bot-auth-test/plain', ['nonce' => 'three']);
    $forged['Signature'] = 'sig1=:' . base64_encode(str_repeat("\x01", 64)) . ':';
    $this->assertSame(403, $this->fetch('/web-bot-auth-test/plain', $forged)->getStatusCode());
    $this->waitForTraffic(3);
    $this->assertSame(1, $count('invalid'));
  }

  /**
   * The traffic report counts requests after they are served.
   */
  public function testTrafficReport(): void {
    KnownAgent::create(['id' => 'agent', 'label' => 'Example agent', 'identifier' => 'https://agent.example'])->save();
    $this->fetch('/web-bot-auth-test/plain', $this->signedFor('/web-bot-auth-test/plain'));
    $this->fetch('/web-bot-auth-test/plain', $this->signedFor('/web-bot-auth-test/plain', ['nonce' => 'one']));
    $expired = $this->signedFor('/web-bot-auth-test/plain', ['created' => time() - 1000, 'expires' => time() - 900]);
    $this->fetch('/web-bot-auth-test/plain', $expired);
    $this->fetch('/web-bot-auth-test/plain');
    $this->waitForTraffic(3);

    $this->drupalLogin($this->drupalCreateUser(['view web bot auth report']));
    $this->drupalGet('/admin/reports/web-bot-auth');
    $this->assertSession()->elementTextContains('css', 'table caption', 'Requests per agent');
    $row = $this->assertSession()->elementExists('xpath', '//table[1]//tr[td[contains(., "' . self::AGENT . '") and not(contains(., "Claimed"))]]');
    $this->assertStringContainsString('Example agent', $row->getText());
    $cells = $row->findAll('css', 'td');
    $this->assertSame('2', $cells[1]->getText(), 'Verified.');
    $this->assertSame('0', $cells[2]->getText(), 'A claim is never counted as the agent itself.');
    // The failed claim has a row of its own, marked as a claim.
    $claim = $this->assertSession()->elementExists('xpath', '//table[1]//tr[td[contains(., "Claimed, not verified") and contains(., "' . self::AGENT . '")]]');
    $this->assertSame('1', $claim->findAll('css', 'td')[2]->getText(), 'Invalid, as a claim of a known agent.');
    $this->assertSession()->pageTextContains('Signature has expired');
    $this->assertSession()->linkExists('30 days');
    $this->assertSession()->elementTextEquals('css', '.web-bot-auth-period [aria-current="page"]', '7 days');
    $this->assertSession()->elementExists('css', '.web-bot-auth-scroll[role="region"][tabindex="0"] table');

    // Nothing about the clients was stored.
    $columns = array_keys((array) $this->container->get('database')->query('SELECT * FROM {web_bot_auth_traffic}')?->fetchAssoc());
    $this->assertSame(['day', 'agent_hash', 'agent', 'claimed', 'outcome', 'reason', 'requests'], $columns);
  }

}
