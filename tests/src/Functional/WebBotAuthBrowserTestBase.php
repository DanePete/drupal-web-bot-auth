<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Functional;

use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\web_bot_auth\Traits\SignsRequestsTrait;
use Drupal\web_bot_auth_test\FakeDirectoryServer;
use GuzzleHttp\Client;
use Psr\Http\Message\ResponseInterface;

/**
 * Base for functional tests: a site whose directory servers are fakes.
 */
abstract class WebBotAuthBrowserTestBase extends BrowserTestBase {

  use SignsRequestsTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['web_bot_auth', 'web_bot_auth_test', 'page_cache', 'dynamic_page_cache'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * The agent's key, served at its well-known directory.
   *
   * @var array{secret: string, public: string, jwk: array<string, string>, thumbprint: string}
   */
  protected array $agentKey;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    // The fake resolver answers with TEST-NET-1; allow it for these tests.
    $this->writeSettings([
      'settings' => [
        'web_bot_auth_allowed_ip_ranges' => (object) ['value' => ['192.0.2.0/24'], 'required' => TRUE],
      ],
    ]);
    // The test site is served over plain HTTP.
    $this->config('web_bot_auth.settings')->set('allow_insecure_transport', TRUE)->save();
    $this->agentKey = $this->generateAgentKey();
    $this->serveDirectory('https://agent.example/.well-known/http-message-signatures-directory', $this->jwks([$this->agentKey['jwk']]));
  }

  /**
   * Serves a key directory from the fake server.
   */
  protected function serveDirectory(string $url, string $body, string $type = 'application/http-message-signatures-directory+json'): void {
    FakeDirectoryServer::serve($this->container->get('state'), $url, 200, ['Content-Type' => $type], $body);
  }

  /**
   * Requests a page outside the Mink session, with exact headers.
   *
   * Mink keeps request headers for every later request, which would leak a
   * signature into requests meant to be unsigned, so signed requests use a
   * plain client that carries only the test site cookie.
   *
   * @param string $path
   *   The path.
   * @param array<string, string> $headers
   *   The request headers.
   */
  protected function fetch(string $path, array $headers = []): ResponseInterface {
    $client = new Client(['http_errors' => FALSE, 'allow_redirects' => FALSE, 'cookies' => FALSE]);
    $headers['Cookie'] = 'SIMPLETEST_USER_AGENT=' . rawurlencode((string) drupal_generate_test_ua($this->databasePrefix));
    $headers += ['User-Agent' => 'Web Bot Auth tests'];
    return $client->request('GET', $this->buildUrl($path), ['headers' => $headers]);
  }

  /**
   * Returns signature headers for a request to a path on the test site.
   *
   * @param string $path
   *   The path.
   * @param array<string, mixed> $options
   *   Options for SignsRequestsTrait::signedHeaders().
   * @param array{secret: string, thumbprint: string}|null $key
   *   The key, by default the agent key.
   *
   * @return array<string, string>
   *   The headers.
   */
  protected function signedFor(string $path, array $options = [], ?array $key = NULL): array {
    $url = parse_url($this->buildUrl($path));
    $this->assertIsArray($url);
    $this->assertArrayHasKey('host', $url);
    $this->assertArrayHasKey('path', $url);
    $authority = $url['host'] . (isset($url['port']) ? ':' . $url['port'] : '');
    return $this->signedHeaders($key ?? $this->agentKey, $options['agent'] ?? 'https://agent.example', $options + [
      'authority' => $authority,
      'target' => $url['path'] . (isset($url['query']) ? '?' . $url['query'] : ''),
    ]);
  }

  /**
   * Waits until the traffic table holds a number of requests.
   *
   * Counts are written after the response has been sent, so the test
   * process may get there first; this waits on the condition, bounded.
   */
  protected function waitForTraffic(int $requests): void {
    $deadline = microtime(TRUE) + 10;
    do {
      $count = (int) $this->container->get('database')->query('SELECT SUM([requests]) FROM {web_bot_auth_traffic}')?->fetchField();
      if ($count >= $requests) {
        return;
      }
      usleep(50000);
    } while (microtime(TRUE) < $deadline);
    $this->fail(sprintf('Expected %d counted requests, found %d.', $requests, $count));
  }

}
